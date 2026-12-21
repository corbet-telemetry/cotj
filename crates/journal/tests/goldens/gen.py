# Run: python3 -I gen.py <this directory>. Writes <kind>.json (canonical) and <kind>.leaf (SHA-256(0x00 || json)).
# Independent golden generator: Python's json with sorted keys and compact separators equals RFC 8785
# for this data (ASCII keys, no floats, strings without control characters).
import json, hashlib, sys
out = sys.argv[1]
H = lambda c: c * 64
# service is required on every record; one about no service carries the producer's reserved key
common = lambda kind, producer, seq, **kw: dict(
    schema="corbet.cot.journal.record/1.0", kind=kind, producer=producer, producer_seq=seq,
    service="corbet.cot.%s@production" % producer,
    at_ns="1766102400000000000", recorded_at_ns="1766102400500000000", refs=[], **kw)
recs = {}
recs["verdict"] = {**common("verdict","r",7), "service":"infra.node@production/host:edge-0", "from":"healthy","to":"degraded",
  "reason":"heartbeat missed: \"quorum\" \\ lost \u00e9\u20ac","generation":H("e"),
  "refs":[{"store":"journal_evidence","from_ns":"1766102300000000000","to_ns":"1766102400000000000","hash":H("a")}]}
recs["verdict_first"] = {**common("verdict","r",1), "service":"infra.node@production/host:edge-0", "from":None,"to":"unknown",
  "reason":"first observation","generation":H("e")}
# the outside judge's own sequence space: (v, service); it judges the box and the judge itself
recs["verdict_v"] = {**common("verdict","v",1), "service":"infra.node@production/host:hostone", "from":"healthy","to":"unknown",
  "reason":"no heartbeat from the box","generation":H("e")}
recs["rules_in_force"] = {**common("rules_in_force","p",3), "generation":H("f"),"applied_to":"example-box","applied_at_ns":"1766102400100000000",
  "drift":[{"target":"hostone","applied_generation":H("9")}]}
recs["alert_raised"] = {**common("alert","n",1), "alert_id":"a-100","event":{"type":"raised"}}
recs["alert_acknowledged"] = {**common("alert","n",2), "alert_id":"a-100","event":{"type":"acknowledged","by":"actor-17"}}
recs["alert_escalated"] = {**common("alert","n",3), "alert_id":"a-100","event":{"type":"escalated","to":"actor-2","after_s":900}}
recs["level"] = {**common("level","q",5), "action":"grant","actor":"actor-17","level":2,"duration_s":3600,
  "sensitivity":"personal","grant_id":"g-5"}
recs["decision"] = {**common("decision","decide",1), "actor":"actor-17","decided":"close after review","incident_id":"corbet.cot.decide@production#0","effect":"closes"}
recs["observed_elsewhere"] = {**common("observed_elsewhere","writer",12), "source":"relay","observation_hash":H("b")}
recs["evidence_lost"] = {**common("evidence_lost","writer",13), "lost":{"store":"journal_evidence","hash":H("c")},
  "why":"expired","found_at_ns":"1766102400400000000"}
recs["evidence_lost_gap"] = {**common("evidence_lost","writer",14), "lost":{"store":"journal_evidence","hash":H("c")},
  "gap":{"producer":"r","service":"infra.node@production/host:edge-0","from_seq":3,"to_seq":5},
  "why":"never arrived","found_at_ns":"1766102400400000000"}
recs["conflict"] = {**common("conflict","writer",15), "subject":{"producer":"r","service":"infra.node@production/host:edge-0","producer_seq":7},
  "original_hash":H("a"),"conflicting_hash":H("b")}
# an episode is sealed under its own service key, in the same (r, service) space as its verdicts
# (the verdict golden above is number 7 of that space)
recs["episode_sealed"] = {**common("episode_sealed","r",8), "service":"infra.node@production/host:edge-0", "first_index":100,"last_index":140,"summary":"degraded then recovered","bundle_hash":H("d")}
for name, rec in recs.items():
    b = json.dumps(rec, sort_keys=True, separators=(",",":"), ensure_ascii=False).encode()
    open(f"{out}/{name}.json","wb").write(b)
    open(f"{out}/{name}.leaf","w").write(hashlib.sha256(b"\x00"+b).hexdigest())
