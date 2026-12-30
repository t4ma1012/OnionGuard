"""Evidence Bundle builder, correlation, size capping, and integrity verification (§6.4, §6.5)."""

from __future__ import annotations

import base64
import hmac
import json
import posixpath
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Any, Literal
from uuid import uuid4

from soar.common.compat import UTC
from soar.common.config import Settings
from soar.common.crypto import canonical_json, hmac_sha256_hex, hmac_verify, sha256_hex
from soar.common.models import (
    Correlation,
    EvidenceBundle,
    EvidenceItem,
    Integrity,
    NormalizedAlert,
    Provenance,
)
from soar.integration.direction import confirm_with_conn
from soar.integration.heuristics import is_long_dns_query, malware_download
from soar.integration.pcap import PcapProvider, PcapResult, flow_key
from soar.integration.zeek_store import ZeekStore

_CONN_SUMMARY_LIMIT = 10_000
_DUMMY_DIGEST = "0" * 64
_HTTP_PORTS = frozenset({80, 443, 8080})
# files.log metadata and hashes only (spec UC03/UC07); SO hashes MD5/SHA1, file bytes are never read
_FILE_FIELDS = (
    "ts", "uid", "fuid", "id.orig_h", "id.resp_h", "id.resp_p", "source", "filename", "mime_type",
    "seen_bytes", "total_bytes", "md5", "sha1", "sha256",
)


def _is_s0_heuristic(alert: NormalizedAlert) -> bool:
    return (
        alert.source == "zeek"
        and alert.original_ref.sid_or_uid.startswith("heuristic:conn_s0:")
    )


def _heuristic_window_end(alert: NormalizedAlert) -> datetime | None:
    """End of the series a Zeek heuristic fired on; only our own excerpts are trusted to say so."""
    if alert.source != "zeek" or not alert.original_ref.sid_or_uid.startswith("heuristic:"):
        return None
    try:
        return datetime.fromtimestamp(float(json.loads(alert.raw_excerpt)["window_end"]), tz=UTC)
    except (ValueError, TypeError, KeyError, OverflowError, OSError):
        return None


def _beacon_events(alert: NormalizedAlert) -> int | None:
    """Regular connections the beacon heuristic counted; None for every other alert."""
    if alert.source != "zeek" or not alert.original_ref.sid_or_uid.startswith("heuristic:beacon:"):
        return None
    try:
        return int(json.loads(alert.raw_excerpt)["count"])
    except (ValueError, TypeError, KeyError):
        return None


def _mark_size_cap_note(item: EvidenceItem) -> None:
    if not item.note:
        item.note = "size_cap"
    elif "size_cap" not in item.note:
        item.note = f"{item.note}; size_cap"


def _sanitize_ftp_record(rec: dict[str, Any]) -> dict[str, Any]:
    cleaned = dict(rec)
    cleaned.pop("password", None)
    return cleaned


def _bundle_canonical_payload(bundle: EvidenceBundle) -> str:
    raw = bundle.model_dump(mode="json", exclude={"integrity"})
    return canonical_json(raw)


def _bundle_serialized_bytes(bundle: EvidenceBundle) -> int:
    dummy = bundle.model_copy(
        update={"integrity": Integrity(sha256_bundle=_DUMMY_DIGEST, hmac_sha256=_DUMMY_DIGEST)}
    )
    return len(canonical_json(dummy.model_dump(mode="json")).encode("utf-8"))


def verify_bundle(bundle: EvidenceBundle, key: bytes) -> bool:
    """Verify both SHA-256 integrity hash and HMAC-SHA256 authenticity tag in constant time."""
    if bundle.integrity is None or not key:
        return False
    payload = _bundle_canonical_payload(bundle)
    expected_sha = sha256_hex(payload)
    sha_ok = hmac.compare_digest(expected_sha, bundle.integrity.sha256_bundle.lower())
    hmac_ok = hmac_verify(key, payload, bundle.integrity.hmac_sha256)
    return sha_ok and hmac_ok


class EvidenceBuilder:
    """Collects bounded, provenance-tagged, correlated, HMAC-signed EvidenceBundles (§6.4)."""

    def __init__(
        self,
        settings: Settings,
        zeek_store: ZeekStore,
        pcap_provider: PcapProvider,
        hmac_key: bytes,
    ) -> None:
        if not hmac_key:
            raise ValueError("hmac_key must not be empty")
        self._settings = settings
        self._zeek_store = zeek_store
        self._pcap_provider = pcap_provider
        self._hmac_key = hmac_key

    def _zeek_path(self, log_name: str) -> str:
        return posixpath.join(self._settings.zeek_dir.rstrip("/") or "/", log_name)

    def _build_suricata_item(self, item_id: str, alert: NormalizedAlert) -> EvidenceItem:
        return EvidenceItem(
            item_id=item_id,
            type="suricata_alert",
            data={
                "signature": alert.signature,
                "sid": alert.original_ref.sid_or_uid,
                "severity_raw": alert.severity_raw,
                "event_time": alert.event_time.isoformat(),
                "src_ip": str(alert.src_ip),
                "dst_ip": str(alert.dst_ip),
                "src_port": alert.src_port,
                "dst_port": alert.dst_port,
                "attacker_ip": str(alert.attacker_ip) if alert.attacker_ip is not None else None,
                "victim_ip": str(alert.victim_ip) if alert.victim_ip is not None else None,
                "victim_port": alert.victim_port,
                "direction_basis": alert.direction_basis,
                "protocol": alert.protocol,
                "flow_id": alert.flow_id,
                "community_id": alert.community_id,
                "raw_excerpt": alert.raw_excerpt,
            },
            available=True,
            provenance=Provenance(
                source="suricata",
                path=alert.original_ref.index_or_file,
                adapter="A",
            ),
        )

    def _build_pcap_item(
        self,
        item_id: str,
        alert: NormalizedAlert,
        pcap_res: PcapResult,
    ) -> EvidenceItem:
        prov = Provenance(source="suricata_pcap", path=alert.pcap_ref, adapter="A")
        max_bytes = self._settings.pcap_max_bytes
        raw = pcap_res.data or b""
        sliced = raw[:max_bytes]
        size_capped = len(raw) > max_bytes

        if pcap_res.status == "missing":
            return EvidenceItem(
                item_id=item_id,
                type="pcap_excerpt",
                available=False,
                reason=pcap_res.reason or "no_pcap",
                provenance=prov,
            )

        if pcap_res.status == "ambiguous":
            note = pcap_res.reason or f"ambiguous flow match: {len(pcap_res.candidates)} candidates"
            return EvidenceItem(
                item_id=item_id,
                type="pcap_excerpt",
                data=list(pcap_res.candidates),
                data_b64=None,
                bytes_included=0,
                ambiguous=True,
                available=True,
                reason=pcap_res.reason,
                note=note,
                provenance=prov,
            )

        b64 = base64.b64encode(sliced).decode("ascii") if sliced else ""
        if pcap_res.status == "partial":
            pkt_desc = (
                f"partial flow: {pcap_res.packets} packets captured"
                if pcap_res.packets is not None
                else "partial flow: incomplete packets"
            )
            if pcap_res.reason:
                pkt_desc = f"{pkt_desc} ({pcap_res.reason})"
            if size_capped:
                pkt_desc = f"{pkt_desc}; truncated to {max_bytes} bytes"
            return EvidenceItem(
                item_id=item_id,
                type="pcap_excerpt",
                data_b64=b64,
                bytes_included=len(sliced),
                partial=True,
                truncated=size_capped,
                available=True,
                reason=pcap_res.reason,
                note=pkt_desc,
                provenance=prov,
            )

        if pcap_res.status == "truncated" or size_capped:
            note = pcap_res.reason or f"truncated to {len(sliced)} bytes (pcap_max_bytes={max_bytes})"
            return EvidenceItem(
                item_id=item_id,
                type="pcap_excerpt",
                data_b64=b64,
                bytes_included=len(sliced),
                truncated=True,
                available=True,
                reason=pcap_res.reason,
                note=note,
                provenance=prov,
            )

        return EvidenceItem(
            item_id=item_id,
            type="pcap_excerpt",
            data_b64=b64,
            bytes_included=len(sliced),
            truncated=False,
            available=True,
            reason=None,
            note=pcap_res.reason,
            provenance=prov,
        )

    def _has_community_id_conflict(
        self,
        alert: NormalizedAlert,
        in_memory_zeek_rows: list[dict[str, Any]],
    ) -> bool:
        if not alert.community_id:
            return False

        src = str(alert.src_ip)
        dst = str(alert.dst_ip)
        sport = alert.src_port
        dport = alert.dst_port
        alert_ips = {src, dst}
        attacker = str(alert.attacker_ip) if alert.attacker_ip is not None else None
        victim = str(alert.victim_ip) if alert.victim_ip is not None else None
        vport = alert.victim_port

        def _tuple_differs(orig_h: Any, resp_h: Any, resp_p: Any) -> bool:
            resp_p_int = int(resp_p) if resp_p is not None and not isinstance(resp_p, bool) else None
            if attacker is not None and victim is not None:
                if orig_h is not None and str(orig_h) != attacker:
                    return True
                if resp_h is not None and str(resp_h) != victim:
                    return True
                if vport is not None and resp_p_int is not None and resp_p_int != vport:
                    return True
            if orig_h is not None and resp_h is not None:
                o_str = str(orig_h)
                r_str = str(resp_h)
                if {o_str, r_str} != alert_ips:
                    return True
                if o_str == src and r_str == dst:
                    if dport is not None and resp_p_int is not None and resp_p_int != dport:
                        return True
                    return False
                if sport is not None and resp_p_int is not None and resp_p_int != sport:
                    return True
                return False
            if orig_h is not None and str(orig_h) not in alert_ips:
                return True
            if resp_h is not None and str(resp_h) not in alert_ips:
                return True
            return False

        store_conns = self._zeek_store.query_by_community_id(alert.community_id, log="conn", limit=10)
        in_mem_conns = [
            rec
            for rec in in_memory_zeek_rows
            if rec.get("community_id") == alert.community_id and rec.get("log", "conn") == "conn"
        ]
        if alert.direction_basis == "unresolved" and (store_conns or in_mem_conns):
            return True

        for rec in self._zeek_store.query_by_community_id(alert.community_id, log=None, limit=100):
            if _tuple_differs(rec.get("id.orig_h"), rec.get("id.resp_h"), rec.get("id.resp_p")):
                return True

        for rec in in_memory_zeek_rows:
            if rec.get("community_id") == alert.community_id and _tuple_differs(
                rec.get("id.orig_h"),
                rec.get("id.resp_h"),
                rec.get("id.resp_p"),
            ):
                return True

        return False

    def _apply_size_cap(self, bundle: EvidenceBundle) -> None:
        max_bytes = self._settings.bundle_max_bytes
        while _bundle_serialized_bytes(bundle) > max_bytes:
            list_candidates = [
                item
                for item in bundle.evidence_items
                if isinstance(item.data, list) and len(item.data) > 0
            ]
            if list_candidates:
                largest = max(
                    list_candidates,
                    key=lambda it: len(canonical_json(it.data).encode("utf-8")),
                )
                assert isinstance(largest.data, list)
                new_len = len(largest.data) // 2
                largest.data = largest.data[:new_len]
                largest.truncated = True
                _mark_size_cap_note(largest)
                continue

            b64_candidates = [
                item
                for item in bundle.evidence_items
                if item.data_b64 is not None and len(item.data_b64) > 0
            ]
            if b64_candidates:
                largest_b64 = max(b64_candidates, key=lambda it: len(it.data_b64 or ""))
                raw = base64.b64decode(largest_b64.data_b64 or "")
                trimmed = raw[: len(raw) // 2]
                largest_b64.data_b64 = base64.b64encode(trimmed).decode("ascii") if trimmed else ""
                largest_b64.bytes_included = len(trimmed)
                largest_b64.truncated = True
                _mark_size_cap_note(largest_b64)
                continue

            excerpt_candidates = [
                item
                for item in bundle.evidence_items
                if isinstance(item.data, dict)
                and isinstance(item.data.get("raw_excerpt"), str)
                and len(item.data["raw_excerpt"]) > 0
            ]
            if excerpt_candidates:
                largest_ex = max(
                    excerpt_candidates,
                    key=lambda it: len(str(it.data["raw_excerpt"])) if isinstance(it.data, dict) else 0,
                )
                assert isinstance(largest_ex.data, dict)
                excerpt = largest_ex.data["raw_excerpt"]
                largest_ex.data["raw_excerpt"] = excerpt[: len(excerpt) // 2]
                largest_ex.truncated = True
                _mark_size_cap_note(largest_ex)
                continue

            if bundle.alert.raw_excerpt:
                bundle.alert.raw_excerpt = bundle.alert.raw_excerpt[: len(bundle.alert.raw_excerpt) // 2]
                continue

            break

    def _build_group_item(self, item_id: str, group: Sequence[NormalizedAlert]) -> EvidenceItem:
        """What the merged repeats add: how many, from when to when, and which flows."""
        cap = self._settings.evidence_max_items_per_type
        flows = list(dict.fromkeys(a.community_id for a in group if a.community_id))
        return EvidenceItem(
            item_id=item_id,
            type="alert_group",
            data={
                "alert_count": len(group),
                "signature": group[0].signature,
                "signature_id": group[0].original_ref.sid_or_uid,
                "first_event_time": min(a.event_time for a in group).isoformat(),
                "last_event_time": max(a.event_time for a in group).isoformat(),
                "community_ids": flows[:cap],
                "alert_ids": [a.internal_id for a in group[:cap]],
            },
            count_total=len(group),
            truncated=len(group) > cap or len(flows) > cap,
            provenance=Provenance(source="integration", adapter="A"),  # derived: not a corroborating source
        )

    async def build(self, alert: NormalizedAlert, repeats: Sequence[NormalizedAlert] = ()) -> EvidenceBundle:
        """Collect evidence around *alert* (and later *repeats* of it), correlate, cap the size, and sign."""
        bundle_id = f"ev-bundle-{uuid4()}"
        # a beacon series can last far longer than evidence_after_seconds after its first connection
        last_seen = max(
            [a.event_time for a in (alert, *repeats)]
            + [end for a in (alert, *repeats) if (end := _heuristic_window_end(a)) is not None]
        )
        t_from = alert.event_time - timedelta(seconds=self._settings.evidence_before_seconds)
        t_to = last_seen + timedelta(seconds=self._settings.evidence_after_seconds)
        max_items = self._settings.evidence_max_items_per_type

        comm_conns: list[dict[str, Any]] = []
        if alert.community_id:
            comm_conns = self._zeek_store.query_by_community_id(
                alert.community_id,
                log="conn",
                limit=10,
            )
            if comm_conns:
                alert_ips = {str(alert.src_ip), str(alert.dst_ip)}
                preferred = next(
                    (
                        r
                        for r in comm_conns
                        if {str(r.get("id.orig_h")), str(r.get("id.resp_h"))} == alert_ips
                    ),
                    comm_conns[0],
                )
                alert = confirm_with_conn(alert, preferred)

        attacker_ip = str(alert.attacker_ip) if alert.attacker_ip is not None else None
        victim_ip = str(alert.victim_ip) if alert.victim_ip is not None else None
        victim_port = alert.victim_port
        direction_ok = attacker_ip is not None and victim_ip is not None
        # Zeek logs are keyed by who opened the connection, which for a beacon is the victim.
        orig_ip, resp_ip, service_port = attacker_ip, victim_ip, victim_port
        if alert.direction_basis == "zeek_conn_resp_h":
            orig_ip, resp_ip, service_port = victim_ip, attacker_ip, alert.dst_port
        beacon_events = _beacon_events(alert)

        items: list[EvidenceItem] = []
        zeek_rows_seen: list[dict[str, Any]] = []

        def next_id() -> str:
            return f"{bundle_id}#item{len(items)}"

        if alert.source == "suricata":
            items.append(self._build_suricata_item(next_id(), alert))
        if repeats:
            items.append(self._build_group_item(next_id(), [alert, *repeats]))

        # Zeek connection summary (always included; queries use resolved attacker/victim direction)
        if direction_ok:
            assert orig_ip is not None and resp_ip is not None
            conn_rows, conn_total = self._zeek_store.query(
                "conn",
                orig_h=orig_ip,
                resp_h=resp_ip,
                resp_p=service_port,
                t_from=t_from,
                t_to=t_to,
                limit=_CONN_SUMMARY_LIMIT,
            )
            if conn_total == 0 and comm_conns and not self._has_community_id_conflict(alert, comm_conns):
                matched_comm = [
                    r
                    for r in comm_conns
                    if str(r.get("id.orig_h")) == orig_ip and str(r.get("id.resp_h")) == resp_ip
                ]
                if matched_comm:
                    conn_rows = matched_comm
                    conn_total = len(matched_comm)
        else:
            conn_rows, conn_total = ([], 0)

        zeek_rows_seen.extend(conn_rows)
        conn_prov = Provenance(source="zeek", path=self._zeek_path("conn.log"), adapter="A")
        if conn_total == 0:
            items.append(
                EvidenceItem(
                    item_id=next_id(),
                    type="zeek_conn_summary",
                    data={
                        "orig_h": orig_ip,
                        "resp_h": resp_ip,
                        "resp_p": service_port,
                        "sessions": 0,
                        "conn_states": {},
                    },
                    count_total=0,
                    truncated=False,
                    available=False,
                    reason="direction_unresolved" if not direction_ok else "no_records_in_window",
                    provenance=conn_prov,
                )
            )
        else:
            conn_states: dict[str, int] = {}
            for row in conn_rows:
                state = str(row.get("conn_state") or "UNKNOWN")
                conn_states[state] = conn_states.get(state, 0) + 1
            summary: dict[str, Any] = {
                "orig_h": orig_ip,
                "resp_h": resp_ip,
                "resp_p": service_port,
                "sessions": conn_total,
                "conn_states": conn_states,
            }
            if beacon_events is not None:
                summary["periodic_events"] = beacon_events  # only a detected beacon has this; PCY-CONTAIN-C2 needs it
                # the periodicity itself is the evidence: seconds since the first connection
                stamps = sorted(float(row["ts"]) for row in conn_rows)
                summary["start_offsets_s"] = [round(t - stamps[0], 1) for t in stamps[:max_items]]
            items.append(
                EvidenceItem(
                    item_id=next_id(),
                    type="zeek_conn_summary",
                    data=summary,
                    count_total=conn_total,
                    truncated=conn_total > len(conn_rows),
                    available=True,
                    provenance=conn_prov,
                )
            )

        # Port-specific detailed Zeek log item (secondary for UC02 when ftp.log is absent)
        if direction_ok and service_port == 21:
            assert orig_ip is not None and resp_ip is not None
            all_ftp_rows, ftp_total = self._zeek_store.query(
                "ftp",
                orig_h=orig_ip,
                resp_h=resp_ip,
                resp_p=21,
                t_from=t_from,
                t_to=t_to,
                limit=_CONN_SUMMARY_LIMIT,
            )
            reply_code_counts: dict[str, int] = {}
            for row in all_ftp_rows:
                code = row.get("reply_code")
                if code is not None and not isinstance(code, bool):
                    try:
                        code_key = str(int(code))
                    except (TypeError, ValueError):
                        code_key = str(code)
                else:
                    code_key = "UNKNOWN"
                reply_code_counts[code_key] = reply_code_counts.get(code_key, 0) + 1
            ftp_rows = all_ftp_rows[:max_items]
            zeek_rows_seen.extend(all_ftp_rows)
            clean_ftp = [_sanitize_ftp_record(r) for r in ftp_rows]
            ftp_prov = Provenance(
                source="zeek",
                path=self._zeek_path("ftp.log"),
                adapter="A",
                extra={"reply_code_counts": reply_code_counts} if ftp_total > 0 else {},
            )
            if ftp_total == 0:
                items.append(
                    EvidenceItem(
                        item_id=next_id(),
                        type="zeek_ftp_log",
                        data=[],
                        count_total=0,
                        truncated=False,
                        available=False,
                        reason="no_records_in_window",
                        provenance=ftp_prov,
                    )
                )
            else:
                items.append(
                    EvidenceItem(
                        item_id=next_id(),
                        type="zeek_ftp_log",
                        data=clean_ftp,
                        count_total=ftp_total,
                        truncated=ftp_total > len(clean_ftp),
                        available=True,
                        provenance=ftp_prov,
                    )
                )
        elif direction_ok and (service_port in _HTTP_PORTS or beacon_events is not None):
            assert orig_ip is not None and resp_ip is not None
            http_rows, http_total = self._zeek_store.query(
                "http",
                orig_h=orig_ip,
                resp_h=resp_ip,
                resp_p=service_port,
                t_from=t_from,
                t_to=t_to,
                limit=max_items,
            )
            zeek_rows_seen.extend(http_rows)
            http_prov = Provenance(source="zeek", path=self._zeek_path("http.log"), adapter="A")
            if http_total == 0:
                items.append(
                    EvidenceItem(
                        item_id=next_id(),
                        type="zeek_http_log",
                        data=[],
                        count_total=0,
                        truncated=False,
                        available=False,
                        reason="no_records_in_window",
                        provenance=http_prov,
                    )
                )
            else:
                items.append(
                    EvidenceItem(
                        item_id=next_id(),
                        type="zeek_http_log",
                        data=http_rows,
                        count_total=http_total,
                        truncated=http_total > len(http_rows),
                        available=True,
                        provenance=http_prov,
                    )
                )

        # DNS tunnel: count the distinct long names again from the stored records; PCY-CONTAIN-DNS-EXFIL needs it
        if direction_ok and alert.original_ref.sid_or_uid.startswith("heuristic:dns_tunnel:"):
            assert orig_ip is not None and resp_ip is not None
            dns_rows, _ = self._zeek_store.query(
                "dns", orig_h=orig_ip, resp_h=resp_ip, resp_p=53, t_from=t_from, t_to=t_to, limit=_CONN_SUMMARY_LIMIT
            )
            zeek_rows_seen.extend(dns_rows)
            names = list(dict.fromkeys(str(r["query"]) for r in dns_rows if is_long_dns_query(r.get("query"))))
            dns_prov = Provenance(source="zeek", path=self._zeek_path("dns.log"), adapter="A")
            items.append(
                EvidenceItem(
                    item_id=next_id(),
                    type="zeek_dns_summary",
                    data={
                        "orig_h": orig_ip,
                        "resp_h": resp_ip,
                        "long_queries": len(names),
                        "longest_name": max((len(n) for n in names), default=0),
                        "sample_queries": names[: min(max_items, 10)],
                    },
                    count_total=len(names),
                    available=bool(names),
                    reason=None if names else "no_records_in_window",
                    provenance=dns_prov,
                )
            )

        # Known malware: match the hashes again from the stored records; PCY-CONTAIN-MALWARE needs it
        if direction_ok and alert.original_ref.sid_or_uid.startswith("heuristic:malware_file:"):
            assert orig_ip is not None and resp_ip is not None
            names_by_hash = {m.hash: m.name for m in self._settings.malware_hashes}
            candidates, _ = self._zeek_store.query(
                "files", orig_h=orig_ip, resp_h=resp_ip, t_from=t_from, t_to=t_to, limit=_CONN_SUMMARY_LIMIT
            )
            hits = [r for r in candidates if malware_download(r, names_by_hash)]
            zeek_rows_seen.extend(hits)
            items.append(
                EvidenceItem(
                    item_id=next_id(),
                    type="zeek_malware_files",
                    data={
                        "orig_h": orig_ip,
                        "resp_h": resp_ip,
                        "ioc_hits": len(hits),
                        "files": [
                            {
                                **{k: r[k] for k in _FILE_FIELDS if k in r},
                                "known_as": next(
                                    names_by_hash[h]
                                    for h in (str(r.get(k, "")).lower() for k in ("md5", "sha1", "sha256"))
                                    if h in names_by_hash
                                ),
                            }
                            for r in hits[: min(max_items, 10)]
                        ],
                    },
                    count_total=len(hits),
                    available=bool(hits),
                    reason=None if hits else "no_records_in_window",
                    provenance=Provenance(source="zeek", path=self._zeek_path("files.log"), adapter="A"),
                )
            )

        # File metadata for the pair, either way round: a victim downloading from the attacker is a UC07 case
        if direction_ok:
            assert attacker_ip is not None and victim_ip is not None
            file_rows: list[dict[str, Any]] = []
            file_total = 0
            for orig, resp in ((attacker_ip, victim_ip), (victim_ip, attacker_ip)):
                rows, total = self._zeek_store.query(
                    "files", orig_h=orig, resp_h=resp, t_from=t_from, t_to=t_to, limit=max_items
                )
                file_rows += rows
                file_total += total
            if file_total:
                items.append(
                    EvidenceItem(
                        item_id=next_id(),
                        type="zeek_files_log",
                        data=[{k: r[k] for k in _FILE_FIELDS if k in r} for r in file_rows[:max_items]],
                        count_total=file_total,
                        truncated=file_total > min(len(file_rows), max_items),
                        available=True,
                        provenance=Provenance(source="zeek", path=self._zeek_path("files.log"), adapter="A"),
                    )
                )

        # Sample S0 connection log records for UC05 conn_s0 heuristic alerts
        if _is_s0_heuristic(alert):
            s0_rows = [r for r in conn_rows if r.get("conn_state") == "S0"]
            if not s0_rows:
                items.append(
                    EvidenceItem(
                        item_id=next_id(),
                        type="zeek_conn_log",
                        data=[],
                        count_total=0,
                        truncated=False,
                        available=False,
                        reason="no_records_in_window",
                        provenance=conn_prov,
                    )
                )
            else:
                sample_s0 = s0_rows[:max_items]
                all_fetched_are_s0 = conn_total > len(conn_rows) and len(s0_rows) == len(conn_rows)
                s0_total = conn_total if all_fetched_are_s0 else len(s0_rows)
                items.append(
                    EvidenceItem(
                        item_id=next_id(),
                        type="zeek_conn_log",
                        data=sample_s0,
                        count_total=s0_total,
                        truncated=s0_total > len(sample_s0),
                        available=True,
                        provenance=conn_prov,
                    )
                )

        # PCAP excerpt (always included per §6.5)
        pcap_res = await self._pcap_provider.fetch(
            flow_key(alert, self._settings.evidence_before_seconds)
        )
        pcap_item = self._build_pcap_item(next_id(), alert, pcap_res)
        items.append(pcap_item)

        # Cross-source correlation
        level: Literal["corroborated", "partial", "conflicting"]
        if self._has_community_id_conflict(alert, zeek_rows_seen):
            level = "conflicting"
        else:
            sources: set[str] = set()
            if alert.source == "suricata":
                sources.add("suricata")
            if any(it.provenance.source == "zeek" and it.available for it in items):
                sources.add("zeek")
            if pcap_item.available and not pcap_item.partial and not pcap_item.ambiguous:
                sources.add("pcap")

            level = "corroborated" if len(sources) >= 2 else "partial"
            if level == "corroborated" and (pcap_item.partial or pcap_item.ambiguous):
                level = "partial"

        corr_key = (
            f"{attacker_ip}+{victim_ip}+{victim_port}+{t_from.isoformat()}..{t_to.isoformat()}"
            if direction_ok
            else f"{alert.src_ip}+{alert.dst_ip}+{alert.dst_port}+{t_from.isoformat()}..{t_to.isoformat()}"
        )
        correlation = Correlation(
            level=level,
            key=corr_key,
            community_id=alert.community_id,
        )

        bundle = EvidenceBundle(
            bundle_id=bundle_id,
            alert=alert,
            evidence_items=items,
            correlation=correlation,
            integrity=None,
        )
        self._apply_size_cap(bundle)

        payload = _bundle_canonical_payload(bundle)
        integrity = Integrity(
            sha256_bundle=sha256_hex(payload),
            hmac_sha256=hmac_sha256_hex(self._hmac_key, payload),
        )
        return bundle.model_copy(update={"integrity": integrity})
