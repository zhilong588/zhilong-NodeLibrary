from __future__ import annotations
import sys, unittest, json, tempfile, importlib.util
from datetime import datetime, timezone
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import lifecycle
class LifecyclePolicyTests(unittest.TestCase):
 def setUp(self):
  self.node={"type":"vless","tag":"node-a","server":"203.0.113.10","server_port":443,"uuid":"11111111-1111-1111-1111-111111111111"}
 def test_node_fingerprint_ignores_display_tag(self):
  self.assertEqual(lifecycle.node_id(self.node),lifecycle.node_id(dict(self.node,tag="renamed")))
 def test_archive_appends_and_deduplicates(self):
  first=lifecycle.merge_archive({"nodes":{}},[self.node,self.node],"2026-12-22")
  self.assertEqual(len(first["nodes"]),1)
  second=lifecycle.merge_archive(first,[dict(self.node,tag="new label")],"2026-12-23")
  self.assertEqual(len(second["nodes"]),1)
  rec=next(iter(second["nodes"].values()))
  self.assertEqual(rec["first_seen"],"2026-12-22")
  self.assertEqual(rec["last_seen"],"2026-12-23")
  self.assertEqual(rec["daily_status"]["2026-12-23"],"pass")
 def test_two_failures_same_calendar_day_count_once(self):
  rec={}
  self.assertEqual(lifecycle.apply_daily_status(rec,"2026-12-20","fail"),1)
  self.assertEqual(lifecycle.apply_daily_status(rec,"2026-12-20","fail"),1)
  self.assertEqual(lifecycle.apply_daily_status(rec,"2026-12-21","fail"),2)
 def test_pass_wins_over_failure_on_same_day(self):
  rec={}
  lifecycle.apply_daily_status(rec,"2026-12-20","fail")
  self.assertEqual(lifecycle.apply_daily_status(rec,"2026-12-20","pass"),0)
  self.assertEqual(lifecycle.apply_daily_status(rec,"2026-12-20","fail"),0)
 def test_missing_calendar_day_breaks_consecutive_streak(self):
  rec={}
  lifecycle.apply_daily_status(rec,"2026-12-20","fail")
  self.assertEqual(lifecycle.apply_daily_status(rec,"2026-12-22","fail"),1)
 def test_unknown_day_breaks_failure_streak_and_prevents_deletion(self):
  rec={"daily_status":{},"consecutive_failed_days":0}
  for day in ("2026-12-18","2026-12-19","2026-12-20","2026-12-21","2026-12-22"): lifecycle.apply_daily_status(rec,day,"fail")
  self.assertEqual(rec["consecutive_failed_days"],5)
  self.assertEqual(lifecycle.apply_daily_status(rec,"2026-12-23","unknown"),0)
  kept,removed=lifecycle.remove_expired({"nodes":{"node":rec}},set(),"2026-12-23")
  self.assertIn("node",kept["nodes"]); self.assertEqual(removed,[])
 def test_only_five_consecutive_failures_are_removed(self):
  archive={"nodes":{"a":{"consecutive_failed_days":4},"b":{"consecutive_failed_days":5}}}
  kept,removed=lifecycle.remove_expired(archive,set(),"2026-12-22")
  self.assertIn("a",kept["nodes"]); self.assertNotIn("b",kept["nodes"])
  self.assertEqual(len(removed),1)
  self.assertEqual(removed[0]["removal_reason"],"five_consecutive_valid_failure_days")
 def test_protected_nodes_are_never_removed(self):
  archive={"nodes":{"listed":{"consecutive_failed_days":5},"flagged":{"consecutive_failed_days":9,"protected":True}}}
  kept,removed=lifecycle.remove_expired(archive,{"listed"},"2026-12-22")
  self.assertEqual(removed,[]); self.assertEqual(set(kept["nodes"]),{"listed","flagged"})
 def test_feed_rejects_preserved_verified_snapshot(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp); (root/"output").mkdir(); now=datetime.now(timezone.utc)
   stats={"timestamp":now.strftime("%Y-%m-%d %H:%M:%S"),"degraded_mode":False,"output_guard":{"verified":{"preserved":True}},"nodes_verified_output":1}
   (root/"output/stats.json").write_text(json.dumps(stats)); (root/"output/verified.json").write_text(json.dumps({"outbounds":[self.node]}))
   with self.assertRaises(RuntimeError): lifecycle.load_feed(root,now)
 def test_feed_accepts_fresh_verified_snapshot(self):
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp); (root/"output").mkdir(); now=datetime.now(timezone.utc)
   stats={"timestamp":now.strftime("%Y-%m-%d %H:%M:%S"),"degraded_mode":False,"output_guard":{"verified":{"preserved":False}},"nodes_verified_output":1}
   (root/"output/stats.json").write_text(json.dumps(stats)); (root/"output/verified.json").write_text(json.dumps({"outbounds":[self.node]}))
   loaded,nodes=lifecycle.load_feed(root,now)
   self.assertEqual(loaded["nodes_verified_output"],1); self.assertEqual(nodes,[self.node])
 def test_builder_merges_active_nodes_without_mutating_manual_input(self):
  spec=importlib.util.spec_from_file_location("library_build",ROOT/"scripts/build.py")
  module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
  with tempfile.TemporaryDirectory() as tmp:
   root=Path(tmp); manual_dir=root/"database/original"; manual_dir.mkdir(parents=True)
   manual=manual_dir/"my-nodes.txt"
   original_text="vless://11111111-1111-1111-1111-111111111111@manual.example:443?security=tls#manual\n"
   manual.write_text(original_text)
   active=root/"database/active/current.json"; active.parent.mkdir(parents=True)
   active.write_text(json.dumps({"proxies":[{"name":"automatic-http","type":"http","server":"auto.example","port":8080}],"uris":["vless://22222222-2222-2222-2222-222222222222@auto.example:443?security=tls#auto"]}))
   module.ROOT=root; module.INPUT_FILE=manual; module.OUT=root/"output"; module.main()
   self.assertEqual(manual.read_text(),original_text)
   output=json.loads((root/"output/all.json").read_text())
   self.assertEqual(output["automatic_proxy_count"],1); self.assertEqual(output["automatic_uri_count"],1)
   self.assertEqual({p["name"] for p in output["proxies"]},{"manual","automatic-http"})
   uris=(root/"output/all.txt").read_text()
   self.assertIn("auto.example",uris); self.assertIn("manual.example",uris)
 def test_only_real_proxy_outbounds_are_imported(self):
  config={"outbounds":[self.node,{"type":"selector","tag":"select","outbounds":["node-a"]},{"type":"direct","tag":"direct"}]}
  self.assertEqual(lifecycle.valid_node_outbounds(config),[self.node])
if __name__=="__main__": unittest.main()
