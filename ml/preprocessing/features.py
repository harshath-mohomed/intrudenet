def to_features(rec):
    """Convert one Zeek conn.log record (dict) into a feature dict."""
    dur = float(rec.get("duration") or 0)
    ob, rb = int(rec.get("orig_bytes") or 0), int(rec.get("resp_bytes") or 0)
    op, rp = int(rec.get("orig_pkts") or 0), int(rec.get("resp_pkts") or 0)
    hist = rec.get("history") or ""
    proto = rec.get("proto", "")
    tp, tb = op + rp, ob + rb
    return {
        "ts": rec.get("ts"), "src": rec.get("id.orig_h"), "dst": rec.get("id.resp_h"),
        "sport": rec.get("id.orig_p"), "dport": rec.get("id.resp_p"), "proto": proto,
        "duration": dur, "orig_bytes": ob, "resp_bytes": rb, "orig_pkts": op, "resp_pkts": rp,
        "bpp_orig": ob / max(op, 1), "bpp_resp": rb / max(rp, 1),
        "byte_ratio": ob / max(tb, 1), "pkt_ratio": op / max(tp, 1),
        "pkt_rate": tp / max(dur, 1e-3), "byte_rate": tb / max(dur, 1e-3),
        "syn": int("s" in hist.lower()), "fin": int("f" in hist.lower()),
        "rst": int("r" in hist.lower()),
        "proto_tcp": int(proto == "tcp"), "proto_udp": int(proto == "udp"),
    }