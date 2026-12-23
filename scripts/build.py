#!/usr/bin/env python3
"""Build multi-format subscriptions from the single manual input and active snapshot."""
from __future__ import annotations
import base64, hashlib, json, re, zlib
from pathlib import Path
from urllib.parse import urlsplit, parse_qs, unquote, quote
import yaml

ROOT=Path(__file__).resolve().parents[1]
INPUT_FILE=ROOT/"database/original/my-nodes.txt"
OUT=ROOT/"output"
SCHEMES={"vmess","vless","trojan","ss","ssr","hysteria","hysteria2","hy2","tuic","socks","socks5","http","https","anytls","mieru","wireguard","shadowtls","ssh"}
URI_RE=re.compile(r"(?i)(?:vmess|vless|trojan|ss|ssr|hysteria2?|hy2|tuic|socks5?|https?|anytls|mieru|wireguard|shadowtls|ssh)://[^\s\"'<>]+")

def decode_text(raw):
 s=raw.strip(); compact=re.sub(r"\s+","",s)
 if len(compact)>=16 and re.fullmatch(r"[A-Za-z0-9_+/=-]+",compact):
  try:
   decoded=base64.urlsafe_b64decode(compact+"="*(-len(compact)%4)).decode()
   if URI_RE.search(decoded) or "proxies:" in decoded or decoded.lstrip().startswith(("{","[")): return decoded
  except Exception: pass
 return raw

def uri_to_proxy(uri):
 p=urlsplit(uri); scheme=p.scheme.lower(); q=parse_qs(p.query)
 name=unquote(p.fragment) if p.fragment else (p.hostname or scheme)
 host,port=p.hostname,p.port
 if scheme=="vmess":
  payload=uri.split("://",1)[1].split("#",1)[0]
  d=json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4)))
  x={"name":name,"type":"vmess","server":d.get("add"),"port":int(d.get("port",0)),"uuid":d.get("id"),"alterId":int(d.get("aid",0)),"cipher":d.get("scy","auto"),"tls":str(d.get("tls","")).lower()=="tls"}
  if d.get("net")=="ws": x["network"]="ws"; x["ws-opts"]={"path":d.get("path","/"),"headers":{"Host":d["host"]}} if d.get("host") else {"path":d.get("path","/")}
  if d.get("net")=="grpc": x["network"]="grpc"; x["grpc-opts"]={"grpc-service-name":d.get("path","")}
  if d.get("sni"): x["servername"]=d["sni"]
  return x
 if scheme=="vless":
  x={"name":name,"type":"vless","server":host,"port":port,"uuid":unquote(p.username or ""),"network":q.get("type",["tcp"])[0]}
  sec=q.get("security",[""])[0]
  if sec in ("tls","reality"): x["tls"]=True
  if q.get("sni"): x["servername"]=q["sni"][0]
  if q.get("flow"): x["flow"]=q["flow"][0]
  if q.get("fp"): x["client-fingerprint"]=q["fp"][0]
  if sec=="reality": x["reality-opts"]={"public-key":q.get("pbk",[""])[0],"short-id":q.get("sid",[""])[0]}
  if q.get("type",[""])[0]=="ws":
   x["ws-opts"]={"path":q.get("path",["/"])[0]}
   if q.get("host"): x["ws-opts"]["headers"]={"Host":q["host"][0]}
  if q.get("type",[""])[0]=="grpc": x["grpc-opts"]={"grpc-service-name":q.get("serviceName",[""])[0]}
  return x
 if scheme=="trojan":
  x={"name":name,"type":"trojan","server":host,"port":port,"password":unquote(p.username or "")}
  if q.get("sni"): x["sni"]=q["sni"][0]
  if q.get("allowInsecure"): x["skip-cert-verify"]=q["allowInsecure"][0].lower()=="true"
  return x
 if scheme in ("socks","socks5","http","https"):
  x={"name":name,"type":"socks5" if scheme.startswith("socks") else "http","server":host,"port":port}
  if p.username: x["username"]=unquote(p.username)
  if p.password: x["password"]=unquote(p.password)
  if scheme=="https": x["tls"]=True
  return x
 if scheme in ("hysteria2","hy2"):
  x={"name":name,"type":"hysteria2","server":host,"port":port,"password":unquote(p.username or "")}
  for k in ("sni","obfs","obfs-password"):
   if q.get(k): x[k]=q[k][0]
  return x
 if scheme=="hysteria": return {"name":name,"type":"hysteria","server":host,"port":port,"auth":unquote(p.username or "")}
 if scheme=="tuic": return {"name":name,"type":"tuic","server":host,"port":port,"uuid":unquote(p.username or ""),"password":unquote(p.password or ""),"udp":True}
 if scheme=="ss":
  body=uri.split("://",1)[1].split("#",1)[0]
  if "@" not in body: body=base64.urlsafe_b64decode(body+"="*(-len(body)%4)).decode()
  auth,server=body.rsplit("@",1)
  if ":" not in auth: auth=base64.urlsafe_b64decode(auth+"="*(-len(auth)%4)).decode()
  method,password=auth.split(":",1); hp=urlsplit("ss://"+server)
  return {"name":name,"type":"ss","server":hp.hostname,"port":hp.port,"cipher":method,"password":unquote(password)}
 return None

def singbox_to_clash(o):
 if not isinstance(o,dict): return None
 t=str(o.get("type","")).lower(); tls=o.get("tls") or {}; tr=o.get("transport") or {}
 x={"name":str(o.get("tag") or o.get("server") or t)[:80],"type":t,"server":o.get("server"),"port":o.get("server_port")}
 if t in ("shadowsocks","ss"): x.update(type="ss",cipher=o.get("method") or o.get("cipher",""),password=o.get("password",""))
 elif t=="vmess": x.update(type="vmess",uuid=o.get("uuid",""),alterId=int(o.get("alter_id",0) or 0),cipher=o.get("security","auto"))
 elif t=="vless": x.update(type="vless",uuid=o.get("uuid",""))
 elif t=="trojan": x.update(type="trojan",password=o.get("password",""))
 elif t in ("hysteria","hysteria2"): x.update(type=t,password=o.get("password") or o.get("auth") or "")
 elif t=="tuic": x.update(type="tuic",uuid=o.get("uuid",""),password=o.get("password",""),udp=True)
 elif t in ("socks","socks5"): x.update(type="socks5",username=o.get("username",""),password=o.get("password",""))
 elif t in ("http","https"): x.update(type="http",username=o.get("username",""),password=o.get("password",""))
 elif t=="wireguard": x.update(type="wireguard",**{"private-key":o.get("private_key",""),"public-key":o.get("peer_public_key",""),"udp":True})
 elif t=="anytls": x.update(type="anytls",password=o.get("password",""))
 elif t=="mieru": x.update(type="mieru",username=o.get("username",""),password=o.get("password",""))
 elif t=="ssh": x.update(type="ssh",username=o.get("user") or o.get("username",""))
 elif t in ("shadowtls","shadow-tls"): x.update(type="shadow-tls",password=o.get("password",""),version=o.get("version",3))
 elif t=="shadowsocksr": x.update(type="ssr",cipher=o.get("method",""),password=o.get("password",""),protocol=o.get("protocol","origin"),obfs=o.get("obfs","plain"))
 else: return None
 if not x.get("server") or not x.get("port"): return None
 try: x["port"]=int(x["port"])
 except (ValueError,TypeError): return None
 if tls.get("enabled") or tls.get("server_name"):
  x["tls"]=True
  if tls.get("server_name"): x["servername" if t in ("vmess","vless") else "sni"]=tls["server_name"]
  if tls.get("insecure"): x["skip-cert-verify"]=True
 if t=="vless" and tls.get("reality"):
  r=tls["reality"]; x["reality-opts"]={"public-key":r.get("public_key",""),"short-id":r.get("short_id","")}
 if tr.get("type")=="ws": x["network"]="ws"; x["ws-opts"]={"path":tr.get("path","/")}
 if tr.get("type")=="grpc": x["network"]="grpc"; x["grpc-opts"]={"grpc-service-name":tr.get("service_name","")}
 return x

def decode_karing_outbounds(line):
 """Decode Karing sn://config and ulink://install shares to raw sing-box outbounds."""
 try:
  if line.startswith("sn://config?"):
   payload=line.split("?",1)[1].split("#",1)[0]
   packed=base64.urlsafe_b64decode(payload+"="*(-len(payload)%4))
   try: raw=zlib.decompress(packed).decode("utf-8-sig","ignore")
   except zlib.error: raw=zlib.decompress(packed,-zlib.MAX_WBITS).decode("utf-8-sig","ignore")
   decoder=json.JSONDecoder(); objs=[]; i=0
   while i<len(raw):
    if raw[i]=="{":
     try:
      obj,end=decoder.raw_decode(raw[i:])
      if isinstance(obj,dict) and obj.get("type") and obj.get("server") and obj.get("server_port"):
       objs.append(obj); i+=end; continue
     except Exception: pass
    i+=1
   return objs,bool(objs)
  if line.startswith("ulink://install/"):
   q=parse_qs(urlsplit(line).query); payload=q.get("content",[""])[0]
   if not payload: return [],False
   data=json.loads(base64.urlsafe_b64decode(payload+"="*(-len(payload)%4)).decode("utf-8-sig"))
   objs=data if isinstance(data,list) else data.get("outbounds",[data]) if isinstance(data,dict) else []
   objs=[o for o in objs if isinstance(o,dict) and o.get("type") and o.get("server") and o.get("server_port")]
   return objs,bool(objs)
 except Exception: return [],False
 return [],False

def decode_karing(line):
 objs,ok=decode_karing_outbounds(line)
 return [p for p in (singbox_to_clash(o) for o in objs) if p],ok

def make_karing_ulink(outbound):
 """Create a one-node Karing ULink share from a sing-box outbound."""
 if not isinstance(outbound,dict) or not outbound.get("type") or not outbound.get("server") or not outbound.get("server_port"):
  return ""
 payload=base64.b64encode(json.dumps([outbound],ensure_ascii=False,separators=(",",":")).encode("utf-8")).decode("ascii")
 tag=str(outbound.get("tag") or outbound.get("server") or "node")
 return "ulink://install/?content="+quote(payload,safe="")+"&format=json#"+quote(tag,safe="")

def main():
 OUT.mkdir(parents=True,exist_ok=True); (OUT/"karing").mkdir(parents=True,exist_ok=True)
 links=[]; proxies=[]; unknown=[]; seen=set(); karing_original=[]; karing_links=[]; karing_uris=[]
 raw=INPUT_FILE.read_text(encoding="utf-8-sig") if INPUT_FILE.exists() else ""
 text=decode_text(raw)
 for line in text.splitlines():
  line=line.strip()
  if not line: continue
  if line.startswith(("sn://config?","ulink://install/")):
   if line not in karing_original: karing_original.append(line)
   objects,ok=decode_karing_outbounds(line)
   if not ok: unknown.append("Karing share could not be decoded")
   for obj in objects:
    share=make_karing_ulink(obj)
    if share and share not in karing_links: karing_links.append(share)
   parsed=[p for p in (singbox_to_clash(o) for o in objects) if p]
   for p in parsed:
    key=hashlib.sha256(json.dumps(p,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
    if key not in seen: seen.add(key); proxies.append(p)
  for uri in URI_RE.findall(line):
   uri=uri.rstrip("),;]")
   if uri not in links: links.append(uri)
   if uri not in karing_links: karing_links.append(uri)
   if uri not in karing_uris: karing_uris.append(uri)
   try:
    p=uri_to_proxy(uri)
    if p:
     key=hashlib.sha256(json.dumps(p,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
     if key not in seen: seen.add(key); proxies.append(p)
    elif uri.split(":",1)[0].lower()!="ssr": unknown.append("URI retained but not converted: "+uri[:120])
   except Exception as e: unknown.append("URI parse issue: "+str(e)[:100])
 # YAML/JSON configuration pasted as a complete block
 try:
  doc=json.loads(text) if text.lstrip().startswith(("{","[")) else yaml.safe_load(text)
  items=doc.get("proxies",[]) if isinstance(doc,dict) else []
  for p in items if isinstance(items,list) else []:
   if isinstance(p,dict) and p.get("type") and p.get("server") and p.get("port"):
    key=hashlib.sha256(json.dumps(p,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
    if key not in seen: seen.add(key); proxies.append(p)
  if isinstance(doc,dict) and isinstance(doc.get("outbounds"),list):
   for o in doc["outbounds"]:
    p=singbox_to_clash(o)
    if p:
     key=hashlib.sha256(json.dumps(p,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
     if key not in seen: seen.add(key); proxies.append(p)
 except Exception: pass
 active=ROOT/"database/active/current.json"; automatic_proxy_count=0; automatic_uri_count=0
 if active.exists():
  try:
   a=json.loads(active.read_text(encoding="utf-8"))
   for p in a.get("proxies",[]):
    key=hashlib.sha256(json.dumps(p,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
    if key not in seen: seen.add(key); proxies.append(p); automatic_proxy_count+=1
   for u in a.get("uris",[]):
    if isinstance(u,str) and URI_RE.fullmatch(u.strip()):
     value=u.strip()
     if value not in links: links.append(value); automatic_uri_count+=1
     if value not in karing_links: karing_links.append(value)
     if value not in karing_uris: karing_uris.append(value)
  except Exception as e: unknown.append("Active snapshot ignored: "+type(e).__name__)
 OUT.joinpath("all.txt").write_text("\n".join(links)+("\n" if links else ""),encoding="utf-8")
 b64=base64.b64encode("\n".join(links).encode()).decode()
 OUT.joinpath("all-base64.txt").write_text(b64+("\n" if b64 else ""),encoding="utf-8")
 config={"proxies":proxies}
 names=[str(p.get("name") or "Node "+str(i+1)) for i,p in enumerate(proxies)]
 config["proxy-groups"]=[{"name":"🚀 节点选择","type":"select","proxies":names+["DIRECT"]}] if names else []
 config["rules"]=["MATCH,🚀 节点选择"] if names else []
 OUT.joinpath("all.yaml").write_text(yaml.safe_dump(config,allow_unicode=True,sort_keys=False),encoding="utf-8")
 OUT.joinpath("all.json").write_text(json.dumps({"count":len(proxies),"uri_count":len(links),"proxies":proxies,"source_file_count":1 if raw else 0,"automatic_proxy_count":automatic_proxy_count,"automatic_uri_count":automatic_uri_count},ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
 OUT.joinpath("karing/all.txt").write_text("\n".join(karing_links)+("\n" if karing_links else ""),encoding="utf-8")
 OUT.joinpath("karing/ulinks.txt").write_text("\n".join(x for x in karing_links if x.startswith("ulink://"))+("\n" if any(x.startswith("ulink://") for x in karing_links) else ""),encoding="utf-8")
 OUT.joinpath("karing/uris.txt").write_text("\n".join(karing_uris)+("\n" if karing_uris else ""),encoding="utf-8")
 OUT.joinpath("karing/original.txt").write_text("\n".join(karing_original)+("\n" if karing_original else ""),encoding="utf-8")
 OUT.joinpath("unknown-index.txt").write_text("\n".join(unknown)+("\n" if unknown else ""),encoding="utf-8")
 # Explain empty URI feeds explicitly; never disguise YAML as a URI/Base64 feed.
 status = [
  f"节点配置总数: {len(proxies)}",
  f"标准分享 URI 数: {len(links)}",
  f"Karing 可导入分享/URI 数: {len(karing_links)}",
  f"其中生成的 Karing ULink 数: {sum(1 for x in karing_links if x.startswith('ulink://'))}",
  "",
  "订阅文件用途:",
  "- all.yaml: Clash/Mihomo YAML 配置。",
  "- all.json: 结构化节点配置。",
  "- all.txt: 标准分享 URI 列表；没有标准 URI 时为空是正常情况。",
  "- all-base64.txt: 仅对 all.txt 的 URI 列表做 Base64；没有标准 URI 时为空是正常情况。",
  "- karing/all.txt: 已规范化的 Karing ULink 与标准 URI，可含手动及自动收录节点。",
  "- karing/ulinks.txt: 每个识别出的 Sing-box 节点单独生成的 Karing ULink。",
  "- karing/uris.txt: 标准 URI 分享链接；自动收录节点也会写入。",
  "- karing/original.txt: 原始 Karing 分享输入备份，不做改写。",
 ]
 OUT.joinpath("subscription-status.txt").write_text("\n".join(status)+"\n",encoding="utf-8")
 print(f"YAML proxies={len(proxies)} URI links={len(links)} Karing shares={len(karing_links)} unknown={len(unknown)}")
if __name__=="__main__": main()
