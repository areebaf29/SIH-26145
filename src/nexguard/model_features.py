"""Version-one feature vector shared by training and shadow inference."""

from nexguard.features import FeatureWindow

FEATURE_NAMES = (
    "flow_records", "packet_count", "byte_count", "destinations", "destination_ports",
    "packets_per_flow", "ip_bytes_per_packet", "no_port_share", "tcp_share", "udp_share",
)


def model_feature_vector(window: FeatureWindow) -> tuple[int | float, ...]:
    data = window.features
    flows = max(1, data.flow_records)
    return (
        data.flow_records, data.packet_count, data.byte_count,
        data.distinct_destination_ips, data.distinct_destination_ports,
        data.packet_count / flows, data.byte_count / max(1, data.packet_count),
        data.flows_without_destination_port / flows,
        data.protocol_flow_counts.get(6, 0) / flows,
        data.protocol_flow_counts.get(17, 0) / flows,
    )
