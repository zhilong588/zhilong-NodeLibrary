#!/usr/bin/env python3
"""Safe permanent node archive, daily retest and five-calendar-day cleanup."""
from __future__ import annotations
import argparse, asyncio, hashlib, json, os, sys, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
ROOT=Path(__file__).resolve().parents[1]
ARCHIVE=ROOT/"database/archive/nodes.json"
PROTECTED=ROOT/"database/archive/protected.json"
ACTIVE=ROOT/"database/active/current.json"
BACKUP_DIR=ROOT/"database/archive/backups"
BEIJING=ZoneInfo("Asia/Shanghai")
GROUP_TYPES={"selector","urltest","direct","block","dns","dns-out"}
def atomic_json(path:Path,data)->None:
    path.parent.mkdir(parents=True,exist_ok=True)
    fd,tmp=tempfile.mkstemp(prefix="."+path.name+".",dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(data,f,ensure_ascii=False,indent=2,sort_keys=True); f.write("\n")
            f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path)
    except BaseException:
        try: os.unlink(tmp)
        except OSError: pass
        raise
def read_json(path:Path,default):
    if not path.exists(): return default
    with path.open(encoding="utf-8") as f: return json.load(f)
def node_id(outbound:dict)->str:
    canonical=json.dumps({k:v for k,v in outbound.items() if k!="tag"},ensure_ascii=False,sort_keys=True,separators=(",",":"))
    return hashlib.sha256(canonical.encode()).hexdigest()
def valid_node_outbounds(config:dict)->list[dict]:
    return [x for x in config.get("outbounds",[]) if isinstance(x,dict)
            and str(x.get("type","")).lower() not in GROUP_TYPES
            and x.get("type") and x.get("server") and x.get("server_port")]
def beijing_date(now:datetime|None=None)->str:
    return (now or datetime.now(timezone.utc)).astimezone(BEIJING).date().isoformat()
def apply_daily_status(record:dict,day:str,status:str)->int:
    daily=dict(record.get("daily_status") or {}); old=daily.get(day)
    if status=="pass" or (status=="fail" and old!="pass"): daily[day]=status
    record["daily_status"]=dict(sorted(daily.items())[-30:])
    streak=0; cursor=datetime.strptime(day,"%Y-%m-%d").date()
    while record["daily_status"].get(cursor.isoformat())=="fail":
        streak+=1; cursor-=timedelta(days=1)
    record["consecutive_failed_days"]=streak
    return streak
def merge_archive(existing:dict,incoming:list[dict],day:str)->dict:
    records=dict(existing.get("nodes") or {})
    for outbound in incoming:
        key=node_id(outbound); rec=records.get(key)
        if rec is None:
            rec={"id":key,"outbound":outbound,"first_seen":day,"last_seen":day,
                 "daily_status":{},"consecutive_failed_days":0,"protected":False}
            records[key]=rec
        else: rec["outbound"]=outbound; rec["last_seen"]=day
        rec["last_upstream_verified"]=day
        apply_daily_status(rec,day,"pass")
    return {"schema_version":1,"updated_at":day,"nodes":records}
def remove_expired(archive:dict,protected_ids:set[str],day:str):
    kept={}; removed=[]
    for key,rec in (archive.get("nodes") or {}).items():
        if int(rec.get("consecutive_failed_days",0))>=5 and not rec.get("protected") and key not in protected_ids:
            removed.append({**rec,"removed_at":day,"removal_reason":"five_consecutive_valid_failure_days"})
        else: kept[key]=rec
    archive["nodes"]=kept
    return archive,removed
def load_feed(repo:Path,now:datetime):
    stats=read_json(repo/"output/stats.json",None); config=read_json(repo/"output/verified.json",None)
    if not isinstance(stats,dict) or not isinstance(config,dict): raise RuntimeError("上游 stats.json 或 verified.json 缺失/格式错误")
    if stats.get("degraded_mode") is not False: raise RuntimeError("上游处于降级模式或状态不明确；本轮不归档、不累计失败")
    guard=stats.get("output_guard")
    verified_guard=guard.get("verified") if isinstance(guard,dict) else None
    if not isinstance(verified_guard,dict) or verified_guard.get("preserved") is not False:
        raise RuntimeError("上游 verified 是旧结果保留快照或缺少保护状态；本轮不更新当前订阅、不累计失败")
    stamp=datetime.strptime(str(stats["timestamp"]),"%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    age=(now-stamp).total_seconds()
    if age < -300 or age > 36*3600: raise RuntimeError(f"上游结果过期或时间异常：{age:.0f}s")
    nodes=valid_node_outbounds(config); expected=int(stats.get("nodes_verified_output",-1))
    if expected!=len(nodes): raise RuntimeError(f"verified 节点数与 stats 不一致：{len(nodes)} != {expected}")
    return stats,nodes
def main()->int:
    p=argparse.ArgumentParser()
    p.add_argument("--ruomeinode-dir",required=True); p.add_argument("--singbox",default="./sing-box")
    p.add_argument("--concurrency",type=int,default=20); args=p.parse_args()
    now=datetime.now(timezone.utc); day=beijing_date(now); upstream=Path(args.ruomeinode_dir).resolve()
    stats,incoming=load_feed(upstream,now)
    previous_active=read_json(ACTIVE,{})
    previous_stamp=str(previous_active.get("source_updated_at_utc") or "")
    if previous_stamp and str(stats["timestamp"]) <= previous_stamp:
        raise RuntimeError("上游没有产生新一轮有效结果；不重复复测、不累计失败")
    sys.path.insert(0,str(upstream))
    from core.generator import node_to_clash,node_to_url
    from core.parser import Node
    from core.tester import SingBoxTester
    from core.globalping import check_china_reachability
    archive=merge_archive(read_json(ARCHIVE,{"schema_version":1,"nodes":{}}),incoming,day)
    records=archive["nodes"]; nodes=[]; ids=[]
    ordered_records=sorted(records.items(),key=lambda item:(str(item[1].get("last_china_probe") or ""),item[0]))
    for key,rec in ordered_records:
        ob=rec["outbound"]
        nodes.append(Node(type=str(ob["type"]),tag=str(ob.get("tag") or ob["server"]),
                          server=str(ob["server"]),server_port=int(ob["server_port"]),raw=dict(ob)))
        ids.append(key)
    results=[]
    if nodes:
        tester=SingBoxTester(sb_path=args.singbox,concurrency=max(1,min(args.concurrency,50)),
             startup_wait=0.6,request_timeout=6.0,min_latency_ms=0.0,probe_only=False,test_one_timeout=15.0)
        results=asyncio.run(tester.test_all(nodes))
        if len(results)!=len(nodes): raise RuntimeError(f"复测结果不完整：{len(results)} / {len(nodes)}")
        try:
            china_map=asyncio.run(check_china_reachability(
                [(node,0.0,0.0) for node in nodes], timeout=300.0, max_checks=200, reserve=20
            ))
        except Exception as exc:
            print(f"GlobalPing 国内复测暂不可用：{type(exc).__name__}；本轮未知结果不计失败")
            china_map={}
        for key,node,result in zip(ids,nodes,results,strict=True):
            china_result=china_map.get(node.fingerprint())
            if china_result is not None: records[key]["last_china_probe"]=day
            records[key]["last_singbox_result"]="pass" if result.success else str(result.error or "unknown")[:160]
            if china_result is False:
                apply_daily_status(records[key],day,"fail"); records[key]["last_failed_retest"]=day
            elif result.success and china_result is True:
                apply_daily_status(records[key],day,"pass"); records[key]["last_successful_retest"]=day
            else:
                apply_daily_status(records[key],day,"unknown"); records[key]["last_inconclusive_retest"]=day
    protected_data=read_json(PROTECTED,{"fingerprints":[]})
    protected_ids=set(protected_data.get("fingerprints") or [])
    archive["updated_at"]=day
    archive,removed=remove_expired(archive,protected_ids,day)
    if removed:
        BACKUP_DIR.mkdir(parents=True,exist_ok=True)
        backup=BACKUP_DIR/f"removed-{day}.json"
        previous=read_json(backup,{"date":day,"nodes":[]})
        backed_up={str(item.get("id")) for item in previous.get("nodes",[]) if isinstance(item,dict)}
        previous["nodes"].extend(item for item in removed if str(item.get("id")) not in backed_up)
        atomic_json(backup,previous)
    proxies=[]; uris=[]; unsupported=[]
    for ob in incoming:
        node=Node(type=str(ob["type"]),tag=str(ob.get("tag") or ob["server"]),
                  server=str(ob["server"]),server_port=int(ob["server_port"]),raw=dict(ob))
        clash=node_to_clash(node); uri=node_to_url(node)
        if clash: proxies.append(clash)
        if uri: uris.append(uri)
        if not clash and not uri: unsupported.append(node.type)
    if incoming and not proxies and not uris:
        raise RuntimeError("上游有已验证节点但无法转换任何节点；为防清空订阅，本轮中止")
    active={"schema_version":1,"updated_at_utc":now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_updated_at_utc":stats["timestamp"],"source_verified_count":len(incoming),
            "proxies":proxies,"uris":uris,"unsupported_types":unsupported}
    atomic_json(ARCHIVE,archive); atomic_json(ACTIVE,active)
    passed=sum(1 for r in results if r.success)
    print(f"verified={len(incoming)} archive={len(records)} retest_pass={passed} removed={len(removed)} protected={len(protected_ids)}")
    print("仅明确失败计数；按北京时间自然日去重；未知结果不计失败；删除前先备份。")
    return 0
if __name__=="__main__": raise SystemExit(main())
