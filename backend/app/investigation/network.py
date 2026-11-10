"""Query persisted telemetry and topology as explicitly separate relationships."""

from collections import defaultdict

from app.models.entities import Alert, Investigation, NetworkEntity, NetworkRelationship


class NetworkRelationshipService:
    @staticmethod
    def for_investigation(db, investigation_id):
        investigation = db.query(Investigation).filter_by(id=investigation_id).first()
        if not investigation:
            raise ValueError("Investigation was not found.")
        selected = db.query(Alert).filter_by(id=investigation.alert_id).first()
        if not selected:
            raise ValueError("The investigation's source alert was not found.")
        ips = {ip for ip in (selected.src_ip, selected.dst_ip) if ip}
        alerts = db.query(Alert).filter(
            (Alert.src_ip.in_(ips)) | (Alert.dst_ip.in_(ips))
        ).all() if ips else [selected]
        grouped = defaultdict(list)
        for alert in alerts:
            grouped[(alert.src_ip, alert.dst_ip, alert.protocol or "Unknown")].append(alert)
        entities = {
            row.ip_address: row for row in db.query(NetworkEntity).filter(
                NetworkEntity.ip_address.in_(ips)
            ).all()
        } if ips else {}
        observed = []
        for (src, dst, protocol), rows in sorted(grouped.items()):
            if src not in ips and dst not in ips:
                continue
            observed.append({
                "relationship_type": "observed_telemetry",
                "source_ip": src,
                "destination_ip": dst,
                "source_metadata": _metadata(entities.get(src)),
                "destination_metadata": _metadata(entities.get(dst)),
                "protocol": protocol,
                "ports": sorted({row.dst_port for row in rows if row.dst_port is not None}),
                "related_event_count": len(rows),
                "event_ids": [row.id for row in rows],
                "direction": f"{src} → {dst}",
            })
        topology = db.query(NetworkRelationship).filter(
            (NetworkRelationship.src_ip.in_(ips)) | (NetworkRelationship.dst_ip.in_(ips))
        ).all() if ips else []
        configured = [{
            "relationship_type": "stored_topology_unverified",
            "source_ip": row.src_ip,
            "destination_ip": row.dst_ip,
            "source_metadata": _metadata(entities.get(row.src_ip)),
            "destination_metadata": _metadata(entities.get(row.dst_ip)),
            "protocol": row.protocol or "Unknown",
            "ports": [row.port] if row.port is not None else [],
            "related_event_count": 0,
            "event_ids": [],
            "direction": f"{row.src_ip} → {row.dst_ip}",
            "topology_relation": row.relation_type,
            "provenance_warning": "Stored topology row has no recorded acquisition provenance.",
        } for row in topology]
        return {
            "investigation_id": investigation_id,
            "anchor_event_id": selected.id,
            "relationships": observed + configured,
            "empty": not observed and not configured,
        }


def _metadata(entity):
    if entity is None:
        return {"known": False, "hostname": None, "device_role": "Unknown", "os_info": None}
    return {"known": True, "hostname": entity.hostname,
            "device_role": entity.device_role or "Unknown", "os_info": entity.os_info}
