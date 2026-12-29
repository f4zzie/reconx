"""Main orchestration engine for defensive ReconX ingestion workflows."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from reconx.adapters.base import AdapterContext, AdapterInput, BaseAdapter
from reconx.adapters.ffuf_adapter import FfufAdapter
from reconx.adapters.http_adapter import HttpAdapter
from reconx.adapters.nmap_adapter import NmapAdapter
from reconx.enrichment.cve_enrichment import EVIDENCE_SOURCE as CVE_SOURCE
from reconx.enrichment.cve_enrichment import CVEEnrichmentPipeline, conflicts
from reconx.config.settings import Settings
from reconx.core.assets import CONFIRMED, FINDING_STATUS_ORDER, BaseAsset, Endpoint, Finding, Host, Port, Service
from reconx.core.correlation import ENDPOINT_PATTERN_SOURCE, CorrelationEngine, CVEProvider
from reconx.core.dedup import DedupEngine
from reconx.core.event_bus import Event, EventBus
from reconx.core.evidence import EvidenceBag
from reconx.core.reconcile import carry_over, contradiction, rekey, single_addresses
from reconx.core.relations import Relation
from reconx.core.scheduler import ScheduledTask, Scheduler, SchedulerResult, TaskStatusEvent
from reconx.core.storage import RunRecord, Storage
from reconx.pipeline.planner import Plan, Planner
from reconx.pipeline.profiles import Profile, get_profile
from reconx.ui.console import ConsoleRenderer


logger = logging.getLogger(__name__)


def _content(item: BaseAsset | Relation) -> dict[str, Any]:
    """Everything an asset or relation states, without the times it was seen."""

    content = {key: value for key, value in item.to_dict().items() if key not in {"first_seen", "last_seen"}}
    content["evidence"] = sorted(
        (entry["fingerprint"], entry["confidence"]) for entry in content["evidence"]
    )
    return content


def _vulnerable_to(finding: Finding) -> Relation:
    return Relation(
        source_id=finding.target_asset_id, relation_type="vulnerable_to", target_id=finding.id,
        confidence=finding.confidence, evidence=EvidenceBag(list(finding.evidence.items)),
    )


@dataclass(slots=True)
class RunSummary:
    """High-level result returned by one orchestrator run."""

    run_id: str
    profile: str
    planned_inputs: int
    ignored_paths: list[str]
    scheduler: SchedulerResult
    asset_counts: dict[str, int]
    relation_count: int
    finding_counts_by_tier: dict[str, int]
    finding_counts_by_status: dict[str, int] = field(default_factory=dict)
    output_path: str | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize summary into JSON-friendly shape."""

        return {
            "run_id": self.run_id,
            "profile": self.profile,
            "planned_inputs": self.planned_inputs,
            "ignored_paths": self.ignored_paths,
            "scheduler": self.scheduler.to_dict(),
            "asset_counts": self.asset_counts,
            "relation_count": self.relation_count,
            "finding_counts_by_tier": self.finding_counts_by_tier,
            "finding_counts_by_status": self.finding_counts_by_status,
            "output_path": self.output_path,
            "warnings": self.warnings,
        }


class Orchestrator:
    """Coordinates planning, adapter execution, dedup, and correlation.

    The orchestrator follows an asset-driven flow:
    1) Adapters ingest authorized scanner outputs and emit typed assets.
    2) Event handlers deduplicate/persist those assets.
    3) Asset-triggered adapters derive additional context.
    4) A final pass derives findings from the merged assets and rates all findings.
       It is a function of the assets, so repeating it gives the same result.
    """

    def __init__(
        self,
        *,
        settings: Settings,
        adapters: list[BaseAdapter] | None = None,
        event_bus: EventBus | None = None,
        dedup: DedupEngine | None = None,
        storage: Storage | None = None,
        correlation_engine: CorrelationEngine | None = None,
    ) -> None:
        self.settings = settings
        self.event_bus = event_bus or EventBus()
        self.dedup = dedup or DedupEngine()
        self.storage = storage or Storage(settings.storage.db_path)

        # A dataset that cannot be used is reported in every run, see _warnings.
        self.cve_provider = CVEProvider.load(settings.correlation.cve_dataset_path)
        self.correlation_engine = correlation_engine or CorrelationEngine()

        default_adapters: list[BaseAdapter] = [
            NmapAdapter(), HttpAdapter(), FfufAdapter(),
        ]
        self.adapters = {adapter.name: adapter for adapter in (adapters or default_adapters)}

        # Standalone CVE enrichment pipeline for deeper analysis
        self.enrichment_pipeline = CVEEnrichmentPipeline(self.cve_provider)
        self.planner = Planner(list(self.adapters.values()))

        self.scheduler = Scheduler(
            worker_count=settings.runtime.worker_count,
            rate_limit_per_sec=settings.runtime.rate_limit_per_sec,
            max_retries=settings.runtime.max_retries,
            backoff_base_seconds=settings.runtime.backoff_base_seconds,
            task_timeout_seconds=settings.runtime.task_timeout_seconds,
            cancel_on_error=settings.runtime.cancel_on_error,
            event_bus=self.event_bus,
        )

        self._active_profile: Profile | None = None
        self._active_run_id: str | None = None
        self._active_context: AdapterContext | None = None
        self._subscription_tokens: list[str] = []
        self._asset_trigger_seen: set[tuple[str, str]] = set()
        # What earlier runs stored about the assets and relations of this run.
        self._earlier: dict[str, BaseAsset | Relation] = {}
        # IDs merged since they were last stored. Every endpoint adds evidence to
        # its host and service, so storing these each time is quadratic.
        self._unsaved: set[str] = set()

    async def ingest(
        self,
        inputs: list[str | Path],
        *,
        profile_name: str = "default",
        output_format: str = "json",
        output_path: str | Path | None = None,
        debug: bool = False,
        show_raw_findings: bool = False,
        enable_console: bool = True,
        extra_context_metadata: dict[str, Any] | None = None,
    ) -> RunSummary:
        """Execute one complete ingestion run."""

        profile = get_profile(profile_name)
        self._active_profile = profile
        if backup := self.storage.upgrade_identities():
            logger.warning("Upgraded the database; the previous version is kept as %s", backup)

        plan = self.planner.build_plan([Path(item) for item in inputs], profile)
        run = self.storage.create_run(
            profile=profile.name,
            input_count=plan.total_inputs,
            metadata={
                "inputs": [str(item) for item in inputs],
                "ignored": [str(path) for path in plan.ignored_paths],
                "cve_dataset": self.cve_provider.info.to_dict() if self.cve_provider.info else None,
                "warnings": self._warnings(profile),
            },
        )
        self._active_run_id = run.run_id
        context_metadata: dict[str, Any] = {"profile": profile.name}
        if extra_context_metadata:
            context_metadata.update(extra_context_metadata)
        self._active_context = AdapterContext(
            event_bus=self.event_bus,
            run_id=run.run_id,
            profile=profile.name,
            debug=debug,
            metadata=context_metadata,
        )
        self._asset_trigger_seen = set()

        self._register_event_handlers(run)

        console_renderer: ConsoleRenderer | None = None
        console_task: asyncio.Task[Any] | None = None
        if enable_console and self.settings.ui.enabled:
            console_renderer = ConsoleRenderer(
                debug=debug or self.settings.ui.debug,
                validated_only=(self.settings.ui.validated_only and not show_raw_findings),
            )
            console_task = asyncio.create_task(console_renderer.attach(self.event_bus))

        scheduler_result: SchedulerResult
        try:
            await self.event_bus.emit(
                "run.started",
                {"run_id": run.run_id, "profile": profile.name, "planned_inputs": plan.total_inputs},
                metadata={"run_id": run.run_id},
            )

            scheduled_tasks = self._build_tasks(plan)
            scheduler_result = await self.scheduler.run(scheduled_tasks)

            # One deterministic final pass across all findings.
            await self._finalize_correlation()

            run_status = "completed" if scheduler_result.failed == 0 else "completed_with_errors"
            self.storage.update_run_status(run.run_id, run_status, ended=True)
            await self.event_bus.emit(
                "run.completed",
                {
                    "run_id": run.run_id,
                    "status": run_status,
                    "scheduler": scheduler_result.to_dict(),
                },
                metadata={"run_id": run.run_id},
            )
        except (KeyboardInterrupt, asyncio.CancelledError):
            self.storage.update_run_status(run.run_id, "interrupted", ended=True)
            raise
        except Exception as exc:  # noqa: BLE001
            self.storage.update_run_status(run.run_id, "failed", ended=True)
            await self.event_bus.emit(
                "run.failed",
                {"run_id": run.run_id, "error": str(exc)},
                metadata={"run_id": run.run_id},
            )
            raise
        finally:
            # Nothing left to do after a complete run; also covers Ctrl-C.
            self._save_merged()
            self._add_earlier_evidence()
            if console_renderer is not None:
                console_renderer.stop()
            if console_task is not None:
                await asyncio.sleep(0)
                console_task.cancel()
                try:
                    await console_task
                except asyncio.CancelledError:
                    pass
            self._unregister_event_handlers()

        output_target: str | None = None
        if output_format.lower() == "json":
            target = Path(output_path) if output_path else Path(self.settings.storage.export_dir) / f"{run.run_id}.json"
            output_target = str(self.storage.export_json(target))
        elif output_format.lower() == "jsonl":
            target = Path(output_path) if output_path else Path(self.settings.storage.export_dir) / run.run_id
            output_target = str(self.storage.export_jsonl(target))

        return self._build_summary(
            run_id=run.run_id,
            profile=profile,
            plan=plan,
            scheduler_result=scheduler_result,
            output_path=output_target,
        )

    def ingest_sync(
        self,
        inputs: list[str | Path],
        *,
        profile_name: str = "default",
        output_format: str = "json",
        output_path: str | Path | None = None,
        debug: bool = False,
        show_raw_findings: bool = False,
        enable_console: bool = True,
        extra_context_metadata: dict[str, Any] | None = None,
    ) -> RunSummary:
        """Synchronous wrapper around :meth:`ingest` for CLI invocation."""

        return asyncio.run(
            self.ingest(
                inputs,
                profile_name=profile_name,
                output_format=output_format,
                output_path=output_path,
                debug=debug,
                show_raw_findings=show_raw_findings,
                enable_console=enable_console,
                extra_context_metadata=extra_context_metadata,
            )
        )

    def close(self) -> None:
        """Close persistent resources."""

        self.storage.close()

    def _register_event_handlers(self, run: RunRecord) -> None:
        """Attach event handlers for this active run."""

        self._subscription_tokens = []
        self._subscription_tokens.append(
            self.event_bus.subscribe("asset.*", self._handle_asset_event, name="orchestrator-assets")
        )
        self._subscription_tokens.append(
            self.event_bus.subscribe("relation.created", self._handle_relation_event, name="orchestrator-relations")
        )
        self._subscription_tokens.append(
            self.event_bus.subscribe("task.status", self._handle_task_status_event, name="orchestrator-task-status")
        )
        logger.debug("Registered %d subscriptions for run %s", len(self._subscription_tokens), run.run_id)

    def _unregister_event_handlers(self) -> None:
        """Detach run-scoped event handlers."""

        for token in self._subscription_tokens:
            self.event_bus.unsubscribe(token)
        self._subscription_tokens = []

    def _build_tasks(self, plan: Plan) -> list[ScheduledTask]:
        """Build scheduler tasks from file-based adapter plan."""

        if self._active_context is None:
            raise RuntimeError("No active adapter context")

        tasks: list[ScheduledTask] = []
        adapter_task_ids: list[str] = []

        for adapter_name, items in plan.adapter_inputs.items():
            adapter = self.adapters.get(adapter_name)
            if adapter is None:
                continue

            for index, item in enumerate(items):
                task_name = f"{adapter_name}:{index + 1}"

                async def run_item(
                    adapter: BaseAdapter = adapter,
                    item: AdapterInput = item,
                    context: AdapterContext = self._active_context,
                ) -> None:
                    await adapter.run(item, context)

                task = ScheduledTask(
                    name=task_name,
                    module=f"adapter.{adapter_name}",
                    run=run_item,
                    metadata={"input": str(item.value)},
                )
                tasks.append(task)
                adapter_task_ids.append(task.id)

        async def finalize() -> None:
            await self._finalize_correlation()

        tasks.append(
            ScheduledTask(
                name="finalize-correlation",
                module="pipeline.correlation",
                run=finalize,
                dependencies=set(adapter_task_ids),
                metadata={"phase": "post-adapter"},
            )
        )

        return tasks

    async def _handle_asset_event(self, event: Event[Any]) -> None:
        """Persist, deduplicate, and enrich asset events."""

        payload = event.payload
        if not isinstance(payload, BaseAsset):
            return
        if self._active_run_id is None:
            return

        # Derived findings follow from the assets alone, whatever was stored.
        if event.metadata.get("source") != "correlation":
            self._remember_earlier(payload)
        merged_asset, merge = self.dedup.ingest_asset(payload)
        if isinstance(merged_asset, Finding):
            merged_asset.tier = self.correlation_engine.classify_finding_tier(merged_asset)
        if merge.is_new:
            self.storage.upsert_asset(merged_asset, run_id=self._active_run_id)
        elif merge.changed:
            self._unsaved.add(merged_asset.id)

        if self.settings.storage.persist_event_log:
            self.storage.persist_event(
                event_id=event.id,
                topic=event.topic,
                payload=payload.to_dict(),  # what this event reported, not the sum so far
                metadata=event.metadata,
                run_id=self._active_run_id,
                timestamp=event.timestamp,
            )

        await self._trigger_asset_adapters(merged_asset)

    async def _handle_relation_event(self, event: Event[Any]) -> None:
        """Persist relation edges and event records."""

        payload = event.payload
        if not isinstance(payload, Relation):
            return
        if self._active_run_id is None:
            return

        self._remember_earlier(payload)
        relation, merge = self.dedup.ingest_relation(payload)
        if merge.is_new:
            self.storage.upsert_relation(relation, run_id=self._active_run_id)
        elif merge.changed:
            self._unsaved.add(relation.id)

        if self.settings.storage.persist_event_log:
            self.storage.persist_event(
                event_id=event.id,
                topic=event.topic,
                payload=payload.to_dict(),
                metadata=event.metadata,
                run_id=self._active_run_id,
                timestamp=event.timestamp,
            )

    async def _handle_task_status_event(self, event: Event[Any]) -> None:
        """Persist task state transition events."""

        if self._active_run_id is None:
            return
        payload = event.payload
        if not isinstance(payload, TaskStatusEvent):
            return
        if self.settings.storage.persist_event_log:
            self.storage.persist_event(
                event_id=event.id,
                topic=event.topic,
                payload=payload.to_dict(),
                metadata=event.metadata,
                run_id=self._active_run_id,
                timestamp=event.timestamp,
            )

    async def _trigger_asset_adapters(self, asset: BaseAsset) -> None:
        """Run adapters that accept this asset type.

        This keeps orchestration asset-driven while preserving defensive scope:
        adapters only transform/ingest existing data and never launch intrusive
        scans against live targets.
        """

        if self._active_profile is None or self._active_context is None:
            return

        for adapter_name in self._active_profile.enabled_adapters:
            adapter = self.adapters.get(adapter_name)
            if adapter is None:
                continue
            if not adapter.accepts_asset(asset):
                continue

            marker = (adapter.name, asset.id)
            if marker in self._asset_trigger_seen:
                continue
            self._asset_trigger_seen.add(marker)

            item = AdapterInput(
                kind="asset",
                value=asset,
                metadata={"trigger": "asset-event", "asset_type": asset.asset_type},
            )
            try:
                await adapter.run(item, self._active_context)
            except Exception:  # noqa: BLE001
                logger.exception("Asset-triggered adapter %s failed for asset %s", adapter.name, asset.id)

    async def _finalize_correlation(self) -> None:
        """Derive findings from the merged assets and settle every finding."""

        if self._active_run_id is None or self._active_profile is None:
            return

        self._save_merged()
        self._join_names_to_addresses()
        self._add_earlier_evidence()
        self._join_stored_names()
        self._drop_contradictions()

        assets = self.dedup.all_assets()
        hosts = [asset for asset in assets if isinstance(asset, Host)]
        services = [asset for asset in assets if isinstance(asset, Service)]
        endpoints = [asset for asset in assets if isinstance(asset, Endpoint)]

        for service in services:
            found = conflicts(service)
            if found != service.metadata.get("conflicts", []):
                service.metadata["conflicts"] = found
                self.storage.upsert_asset(service, run_id=self._active_run_id)

        derived: list[Finding] = []
        evaluated: set[str] = set()  # evidence sources that were computed anew
        if self._cve_enrichment_enabled(self._active_profile) and not self.cve_provider.problem:
            evaluated |= {CVE_SOURCE, "correlation.cve-enrichment"}
            derived += self._cve_findings(services, hosts)
        if self._active_profile.enable_endpoint_pattern_correlation \
                and self.settings.correlation.high_value_path_rules_enabled:
            evaluated.add(ENDPOINT_PATTERN_SOURCE)
            for endpoint in endpoints:
                derived += self.correlation_engine.analyze_endpoint(endpoint)

        self.correlation_engine.correlate_findings(derived, hosts, endpoints, services)
        self._retract_findings({f.id for f in derived}, evaluated, {asset.id for asset in assets})
        for finding in derived:
            await self._settle_derived(finding)

        findings = [asset for asset in self.dedup.all_assets() if isinstance(asset, Finding)]
        before = {finding.id: _content(finding) for finding in findings}
        for finding in self.correlation_engine.correlate_findings(findings, hosts, endpoints, services):
            if _content(finding) != before[finding.id]:
                self.storage.upsert_asset(finding, run_id=self._active_run_id)
            self._relate(finding)
        self._drop_unproven_relations({asset.id for asset in assets})

    def _cve_findings(self, services: list[Service], hosts: list[Host]) -> list[Finding]:
        """CVE candidates of all services, and a note on each service of what was compared."""

        names = {h.id: {h.value, h.ip, h.hostname, *h.aliases} - {None} for h in hosts}
        by_address = {h.id for h in hosts if h.kind == "ip"}
        reported: list[tuple[set[str | None], int | None, str]] = []
        findings: list[Finding] = []
        # Addresses first. A service known only by a name that an address also
        # carries, for example in reverse DNS, is not proven to be the same one,
        # but the CVEs of its Server header need not be listed twice.
        for service in sorted(services, key=lambda item: (item.host_id not in by_address, item.id)):
            port = self.dedup.get_asset(service.port_id or "")
            number = port.number if isinstance(port, Port) else None
            for result in self.enrichment_pipeline.enrich_services([service]):
                host = names.get(service.host_id, {service.host_id})
                if service.host_id not in by_address:
                    known = {cve for other, on, cve in reported if other & host and number in (on, None)}
                    repeated = {cve for f in result.findings for cve in f.cve_ids if cve in known}
                    result.findings = [f for f in result.findings if not repeated & set(f.cve_ids)]
                    if repeated:
                        result.enrichment_notes.append(
                            f"Already reported for a port of this host: {', '.join(sorted(repeated))}")
                else:
                    reported += [(host, number, cve) for f in result.findings for cve in f.cve_ids]
                findings += result.findings
                notes = result.to_metadata()
                if service.metadata.get("cve_enrichment") != notes:
                    service.metadata["cve_enrichment"] = notes
                    self.storage.upsert_asset(service, run_id=self._active_run_id)
        return findings

    # ── Identity ────────────────────────────────────────────────────────

    def _remember_earlier(self, item: BaseAsset | Relation) -> None:
        """Keep what the database holds about an item before this run overwrites it."""

        if item.id in self._earlier:
            return
        stored: BaseAsset | Relation | None
        if isinstance(item, Relation):
            stored = None if self.dedup.get_relation(item.id) else self.storage.get_relation(item.id)
        else:
            stored = None if self.dedup.get_asset(item.id) else self.storage.get_asset(item.id)
        if stored is not None:
            self._earlier[item.id] = stored

    def _save_merged(self) -> None:
        """Store what was merged since the last time."""

        assets = [a for a in map(self.dedup.get_asset, sorted(self._unsaved)) if a is not None]
        relations = [r for r in map(self.dedup.get_relation, sorted(self._unsaved)) if r is not None]
        self._unsaved = set()
        if assets:
            self.storage.upsert_assets(assets, run_id=self._active_run_id)
        if relations:
            self.storage.upsert_relations(relations, run_id=self._active_run_id)

    def _add_earlier_evidence(self) -> None:
        """Put back what other tools found in earlier runs."""

        for item_id, earlier in self._earlier.items():
            if isinstance(earlier, Relation):
                relation = self.dedup.get_relation(item_id)
                if relation is not None:
                    carry_over(relation, earlier)
                    self.storage.upsert_relation(relation, run_id=self._active_run_id)
            else:
                asset = self.dedup.get_asset(item_id)
                if asset is not None:
                    carry_over(asset, earlier)
                    self.storage.upsert_asset(asset, run_id=self._active_run_id)
        self._earlier = {}

    def _join_names_to_addresses(self) -> None:
        """Move services known by name to the address the name resolves to.

        A tool that was given a name may not say which address answered. If the
        name resolves to exactly one, its port 443 is the address's port 443.
        """

        moves = single_addresses([*self.storage.load_relations(), *self.dedup.all_relations()])
        self._move(self.dedup.all_assets(), self.dedup.all_relations(), moves, stored=False)

    def _join_stored_names(self) -> None:
        """The same for services of earlier runs whose name resolves only now."""

        relations = self.storage.load_relations()
        self._move(self.storage.load_assets(), relations, single_addresses(relations), stored=True)

    def _move(
        self, assets: list[BaseAsset], relations: list[Relation], moves: dict[str, str], *, stored: bool
    ) -> None:
        moving = {a.id for a in assets if isinstance(a, (Port, Service)) and a.host_id in moves}
        if not moving:
            return
        affected = [
            a for a in assets if a.id in moving
            or getattr(a, "service_id", None) in moving or getattr(a, "target_asset_id", None) in moving
        ]
        names = {a.id: a.value for a in assets if isinstance(a, Host)}
        origin = {a.id: names.get(a.host_id, a.host_id) for a in affected if isinstance(a, (Port, Service))}
        edges = [r for r in relations if {r.source_id, r.target_id} & {a.id for a in affected}]
        rebuilt, new_edges, ids = rekey(affected, edges, moves)
        for old, new in ids.items():
            if old in origin:
                for asset in rebuilt:
                    if asset.id == new:
                        asset.metadata["reached_by_name"] = {
                            **asset.metadata.get("reached_by_name", {}), origin[old]: True}

        gone = {old for old, new in ids.items() if old != new}
        gone_edges = {r.id for r in edges} - {r.id for r in new_edges}
        self.dedup.remove(gone, gone_edges)
        for asset in rebuilt:
            if ids.get(asset.id) == asset.id:
                self.dedup.replace_asset(asset)  # only what it refers to has changed
                self.storage.upsert_asset(asset, run_id=self._active_run_id)
            else:
                self._absorb_asset(asset, stored=stored)
        for relation in new_edges:
            self._absorb_relation(relation, stored=stored)
        self.storage.delete(gone, gone_edges)
        self._earlier = {key: value for key, value in self._earlier.items() if key not in gone | gone_edges}

    def _absorb_asset(self, item: BaseAsset, *, stored: bool) -> None:
        """Add a moved asset to the one that has its new identity, if there is one."""

        current = self.dedup.get_asset(item.id)
        if stored and current is not None:
            carry_over(current, item)
        else:
            if stored and (known := self.storage.get_asset(item.id)) is not None:
                self.dedup.ingest_asset(known)
            elif not stored:
                self._remember_earlier(item)
            current, _ = self.dedup.ingest_asset(item)
        self.storage.upsert_asset(current, run_id=self._active_run_id)

    def _absorb_relation(self, item: Relation, *, stored: bool) -> None:
        """The same for a relation."""

        current = self.dedup.get_relation(item.id)
        if stored and current is not None:
            carry_over(current, item)
        else:
            if stored and (known := self.storage.get_relation(item.id)) is not None:
                self.dedup.ingest_relation(known)
            elif not stored:
                self._remember_earlier(item)
            current, _ = self.dedup.ingest_relation(item)
        self.storage.upsert_relation(current, run_id=self._active_run_id)

    def _drop_contradictions(self) -> None:
        """Remove relations that the assets they join do not support.

        That includes edges of earlier runs, such as to a port closed since.
        """

        def asset(asset_id: str) -> BaseAsset | None:
            return self.dedup.get_asset(asset_id) or self.storage.get_asset(asset_id)

        touched = {item.id for item in self.dedup.all_assets()}
        found = {r.id: r for r in self.storage.load_relations() if {r.source_id, r.target_id} & touched}
        found.update({r.id: r for r in self.dedup.all_relations()})
        wrong = {
            key: why for key, relation in found.items()
            if relation.relation_type not in ("observed_on", "vulnerable_to")  # see _relate
            and (why := contradiction(relation, asset))
        }
        for key, why in wrong.items():
            logger.debug("Dropped relation %s: %s", key, why)
        if wrong:
            self.dedup.remove(set(), set(wrong))
            self.storage.delete(set(), set(wrong))

    async def _settle_derived(self, finding: Finding) -> None:
        """Store a derived finding if it is new or differs from the stored one."""

        current = self.dedup.get_asset(finding.id)
        if isinstance(current, Finding):
            own = {item.source for item in finding.evidence.items}
            if any(item.source not in own for item in current.evidence.items):
                # Something else reported it too; the usual merge keeps both.
                current.merge_from(finding)
                self.storage.upsert_asset(current, run_id=self._active_run_id)
                return
            if _content(current) == _content(finding):
                return
            finding.first_seen = current.first_seen
            self.dedup.replace_asset(finding)
        await self.event_bus.emit_asset(
            finding,
            metadata={
                "run_id": self._active_run_id,
                "source": "correlation",
                "derived_from": finding.target_asset_id,
            },
        )

    def _retract_findings(self, derived: set[str], evaluated: set[str], targets: set[str]) -> None:
        """Drop derived findings about ``targets`` that their evidence no longer supports.

        This includes what an earlier run left in the same database.
        """

        stored = [*self.storage.load_assets(asset_type="finding"), *self.dedup.all_assets()]
        stale = {
            asset.id for asset in stored
            if isinstance(asset, Finding) and asset.target_asset_id in targets and asset.id not in derived
            and asset.evidence.items and {item.source for item in asset.evidence.items} <= evaluated
        }
        if stale:
            logger.debug("Dropped %d derived finding(s) that the current evidence does not support", len(stale))
            self.dedup.remove(stale, set())
            self.storage.delete(stale, set())

    def _drop_unproven_relations(self, targets: set[str]) -> None:
        """Remove ``vulnerable_to`` edges of ``targets`` without a confirmed finding.

        Older versions stored one for every finding.
        """

        findings = [*self.storage.load_assets(asset_type="finding"), *self.dedup.all_assets()]
        confirmed = {f.id for f in findings if isinstance(f, Finding) and f.status == CONFIRMED}
        unproven = {
            edge.id for edge in [*self.storage.load_relations(), *self.dedup.all_relations()]
            if edge.relation_type == "vulnerable_to" and edge.source_id in targets and edge.target_id not in confirmed
        }
        if unproven:
            self.dedup.remove(set(), unproven)
            self.storage.delete(set(), unproven)

    def _relate(self, finding: Finding) -> None:
        """Link a finding to its asset; only a confirmed one makes the asset vulnerable."""

        edges = [Relation(
            source_id=finding.id, relation_type="observed_on", target_id=finding.target_asset_id,
            confidence=finding.confidence, evidence=EvidenceBag(list(finding.evidence.items)),
        )]
        if finding.status == CONFIRMED:
            edges.append(_vulnerable_to(finding))
        for edge in edges:
            current = self.dedup.get_relation(edge.id)
            if current is not None:
                edge.first_seen, edge.last_seen = current.first_seen, max(current.last_seen, finding.last_seen)
                if _content(current) == _content(edge):
                    continue
            self.dedup.replace_relation(edge)
            self.storage.upsert_relation(edge, run_id=self._active_run_id)

    def findings(self) -> list[tuple[Finding, str]]:
        """Findings with a readable target, strongest claim first."""

        found = [asset for asset in self.dedup.all_assets() if isinstance(asset, Finding)]
        severity = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        found.sort(key=lambda f: (
            -FINDING_STATUS_ORDER[f.status], -severity.get(f.severity, 0), -f.confidence, f.title, f.id))
        return [(finding, self._describe(finding.target_asset_id)) for finding in found]

    def _describe(self, asset_id: str) -> str:
        """Name an asset the way a person would: a URL, or host:port service."""

        asset = self.dedup.get_asset(asset_id)
        if isinstance(asset, Endpoint):
            return asset.url
        if isinstance(asset, Host):
            return asset.value
        if isinstance(asset, Service):
            port = self.dedup.get_asset(asset.port_id or "")
            number = f":{port.number}" if isinstance(port, Port) else ""
            return f"{self._describe(asset.host_id)}{number} {asset.name}"
        return asset_id

    def _build_summary(
        self,
        *,
        run_id: str,
        profile: Profile,
        plan: Plan,
        scheduler_result: SchedulerResult,
        output_path: str | None,
    ) -> RunSummary:
        """Assemble final run summary from in-memory graph state."""

        assets = self.dedup.all_assets()
        asset_counts: dict[str, int] = {}
        for asset in assets:
            asset_counts[asset.asset_type] = asset_counts.get(asset.asset_type, 0) + 1

        findings = [asset for asset in assets if isinstance(asset, Finding)]
        finding_counts = {"validated": 0, "probable": 0, "raw": 0}
        for finding in findings:
            finding_counts[finding.tier] = finding_counts.get(finding.tier, 0) + 1
        by_status = {status: 0 for status in reversed(FINDING_STATUS_ORDER)}
        for finding in findings:
            by_status[finding.status] += 1

        return RunSummary(
            run_id=run_id,
            profile=profile.name,
            planned_inputs=plan.total_inputs,
            ignored_paths=[str(path) for path in plan.ignored_paths],
            scheduler=scheduler_result,
            asset_counts=asset_counts,
            relation_count=len(self.dedup.all_relations()),
            finding_counts_by_tier=finding_counts,
            finding_counts_by_status=by_status,
            output_path=output_path,
            warnings=self._warnings(profile),
        )

    def _cve_enrichment_enabled(self, profile: Profile) -> bool:
        return profile.enable_cve_enrichment and self.settings.correlation.cve_enrichment_enabled

    def _warnings(self, profile: Profile) -> list[str]:
        """Problems that make the results incomplete."""

        if self._cve_enrichment_enabled(profile) and self.cve_provider.problem:
            return [f"CVE enrichment did not run: {self.cve_provider.problem}"]
        return []
