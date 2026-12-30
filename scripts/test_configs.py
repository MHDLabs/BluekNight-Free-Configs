#!/usr/bin/env python3
from __future__ import annotations
import base64, concurrent.futures, ipaddress, json, os, re, socket, statistics, subprocess, tempfile, time, urllib.parse, urllib.request
from pathlib import Path

ROOT=Path.cwd(); SOURCE=ROOT/"BlueKnight.txt"; OUT=ROOT/"results"; CACHE=ROOT/".cache"/"cloudflare"; XRAY=ROOT/".cache"/"xray"/"xray"
WORKERS=max(1,min(int(os.getenv("MAX_WORKERS","24")),64)); TCP_TIMEOUT=float(os.getenv("TCP_TIMEOUT","4")); TUNNEL_TIMEOUT=float(os.getenv("TUNNEL_TIMEOUT","14")); RETRIES=max(0,min(int(os.getenv("RETRIES","1")),3))
TEST_URL="https://www.cloudflare.com/cdn-cgi/trace"
FLAGS={"DE":"🇩🇪","NL":"🇳🇱","US":"🇺🇸","GB":"🇬🇧","FR":"🇫🇷","CA":"🇨🇦","JP":"🇯🇵","SG":"🇸🇬","CH":"🇨🇭","SE":"🇸🇪","FI":"🇫🇮","NO":"🇳🇴","IT":"🇮🇹","ES":"🇪🇸","PL":"🇵🇱","RU":"🇷🇺","TR":"🇹🇷","AE":"🇦🇪","IR":"🇮🇷","HK":"🇭🇰","TW":"🇹🇼","KR":"🇰🇷","IN":"🇮🇳","AU":"🇦🇺","BR":"🇧🇷","UA":"🇺🇦","CZ":"🇨🇿","AT":"🇦🇹","BE":"🇧🇪","DK":"🇩🇰","IE":"🇮🇪","RO":"🇷🇴","GR":"🇬🇷","PT":"🇵🇹","BG":"🇧🇬","HU":"🇭🇺","ID":"🇮🇩","MY":"🇲🇾","TH":"🇹🇭","VN":"🇻🇳","ZA":"🇿🇦","MX":"🇲🇽","AR":"🇦🇷","CL":"🇨🇱","NZ":"🇳🇿","IL":"🇮🇱","SA":"🇸🇦","QA":"🇶🇦","EG":"🇪🇬","PK":"🇵🇰","KZ":"🇰🇿","GE":"🇬🇪","AM":"🇦🇲","AZ":"🇦🇿","BY":"🇧🇾","MD":"🇲🇩","RS":"🇷🇸","HR":"🇭🇷","SI":"🇸🇮","SK":"🇸🇰","LT":"🇱🇹","LV":"🇱🇻","EE":"🇪🇪","IS":"🇮🇸","LU":"🇱🇺","CY":"🇨🇾","AL":"🇦🇱","BA":"🇧🇦","ME":"🇲🇪","MK":"🇲🇰","MA":"🇲🇦","DZ":"🇩🇿","NG":"🇳🇬","KE":"🇰🇪","NP":"🇳🇵","BD":"🇧🇩","IQ":"🇮🇶","KW":"🇰🇼","BH":"🇧🇭","OM":"🇴🇲","AF":"🇦🇫","UZ":"🇺🇿","CN":"🇨🇳","CO":"🇨🇴","CR":"🇨🇷"}
def b64(s):
 s=s.strip(); return base64.urlsafe_b64decode((s+"="*(-len(s)%4)).encode())
def q1(q,k,d=""): return q.get(k,[d])[0]
def name_clean(s): return re.sub(r"\s+"," ",urllib.parse.unquote(s or "").strip())[:100] or "Proxy"
def country_flag(code):
 return "".join(chr(0x1F1E6+ord(c)-65) for c in code) if re.fullmatch(r"[A-Z]{2}",code or "") else "🏳️"
def parse(line):
 scheme,raw=line.split("://",1); scheme=scheme.lower(); u=urllib.parse.urlsplit(line); q=urllib.parse.parse_qs(u.query); name=name_clean(u.fragment)
 if scheme=="vmess":
  o=json.loads(b64(raw.split("#",1)[0]).decode("utf-8-sig")); host=str(o["add"]); port=int(o["port"]); net=str(o.get("net") or "tcp").lower(); tls=str(o.get("tls") or "").lower()=="tls"
  transport={"tcp":"raw","ws":"websocket","grpc":"grpc","kcp":"mkcp","httpupgrade":"httpupgrade","xhttp":"xhttp"}
  if net not in transport: raise ValueError("unsupported vmess transport for current Xray: "+net)
  stream={"method":transport[net]}
  if tls: stream.update(security="tls",tlsSettings={"serverName":o.get("sni") or o.get("host") or host})
  if net=="ws": stream["wsSettings"]={"path":o.get("path") or "/","headers":{"Host":o.get("host") or host}}
  elif net=="grpc": stream["grpcSettings"]={"serviceName":o.get("path") or ""}
  elif net not in ("tcp","kcp","http","domainsocket","quic","ws","grpc"): raise ValueError("unsupported vmess transport "+net)
  out={"protocol":"vmess","settings":{"address":host,"port":port,"id":o["id"],"security":o.get("scy") or "auto"},"streamSettings":stream}
  return out,host,name or name_clean(o.get("ps","")),port,scheme
 if scheme=="vless":
  host,port=u.hostname,u.port
  if not host or not port or not u.username: raise ValueError("invalid vless URI")
  net=q1(q,"type","tcp").lower(); sec=q1(q,"security").lower()
  transport={"tcp":"raw","ws":"websocket","grpc":"grpc","kcp":"mkcp","httpupgrade":"httpupgrade","xhttp":"xhttp"}
  if net not in transport: raise ValueError("unsupported vless transport for current Xray: "+net)
  stream={"method":transport[net]}
  if sec=="tls": stream.update(security="tls",tlsSettings={"serverName":q1(q,"sni",host),"alpn":q.get("alpn",[])})
  elif sec=="reality": stream.update(security="reality",realitySettings={"serverName":q1(q,"sni",host),"publicKey":q1(q,"pbk"),"shortId":q1(q,"sid"),"fingerprint":q1(q,"fp","chrome"),"spiderX":q1(q,"spx","/")})
  if net=="ws": stream["wsSettings"]={"path":q1(q,"path","/"),"headers":{"Host":q1(q,"host",host)}}
  elif net=="grpc": stream["grpcSettings"]={"serviceName":q1(q,"serviceName",q1(q,"service_name"))}
  elif net not in ("tcp","kcp","http","domainsocket","quic","ws","grpc","httpupgrade","xhttp"): raise ValueError("unsupported vless transport "+net)
  user={"id":urllib.parse.unquote(u.username),"encryption":q1(q,"encryption","none")}
  if q1(q,"flow"): user["flow"]=q1(q,"flow")
  settings={"address":host,"port":port,**user}
  return {"protocol":"vless","settings":settings,"streamSettings":stream},host,name,port,scheme
 if scheme=="trojan":
  host,port=u.hostname,u.port
  if not host or not port or not u.username: raise ValueError("invalid trojan URI")
  net=q1(q,"type","tcp").lower(); transport={"tcp":"raw","ws":"websocket","grpc":"grpc","kcp":"mkcp","httpupgrade":"httpupgrade","xhttp":"xhttp"}
  if net not in transport: raise ValueError("unsupported trojan transport for current Xray: "+net)
  stream={"method":transport[net]}
  if q1(q,"security","tls")=="tls": stream.update(security="tls",tlsSettings={"serverName":q1(q,"sni",host),"alpn":q.get("alpn",[])})
  return {"protocol":"trojan","settings":{"address":host,"port":port,"password":urllib.parse.unquote(u.username)},"streamSettings":stream},host,name,port,scheme
 if scheme=="ss":
  body=raw.split("#",1)[0]
  if "@" not in body: body=b64(body).decode()
  p=urllib.parse.urlsplit("ss://"+body); host,port=p.hostname,p.port; auth=p.username or ""; password=urllib.parse.unquote(p.password or "")
  if ":" not in auth and auth:
   try: auth=b64(auth).decode()
   except Exception: pass
  if ":" in auth:
   method=auth.split(":",1)[0]
   if not password: password=auth.split(":",1)[1]
  else: raise ValueError("invalid shadowsocks credentials")
  if not host or not port: raise ValueError("invalid shadowsocks endpoint")
  return {"protocol":"shadowsocks","settings":{"address":host,"port":port,"method":method,"password":password}},host,name,port,scheme
 raise ValueError("unsupported protocol "+scheme)
def cidrs():
 CACHE.mkdir(parents=True,exist_ok=True); paths=[CACHE/"ips-v4.txt",CACHE/"ips-v6.txt"]
 if not all(p.exists() and time.time()-p.stat().st_mtime<86400 for p in paths):
  for url,p in zip(("https://www.cloudflare.com/ips-v4","https://www.cloudflare.com/ips-v6"),paths):
   req=urllib.request.Request(url,headers={"User-Agent":"BlueKnight-Config-Checker/1.0"})
   with urllib.request.urlopen(req,timeout=15) as r: data=r.read().decode().strip()+"\n"
   if not data.strip(): raise RuntimeError("empty Cloudflare CIDR list")
   p.write_text(data)
 return [ipaddress.ip_network(x.strip()) for p in paths for x in p.read_text().splitlines() if x.strip()]
def resolve(host):
 try: return {ipaddress.ip_address(host)}
 except ValueError: return {ipaddress.ip_address(x[4][0].split("%")[0]) for x in socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)}
def is_cf(host,nets):
 try: ips=resolve(host)
 except Exception: return False
 return any(ip in net for ip in ips for net in nets)
def tcp(host,port):
 last=None
 for family,typ,proto,_,addr in socket.getaddrinfo(host,port,type=socket.SOCK_STREAM):
  try:
   with socket.socket(family,typ,proto) as s: s.settimeout(TCP_TIMEOUT); s.connect(addr)
   return
  except OSError as e: last=e
 raise OSError(str(last or "TCP failed"))
def probe(outbound,index):
 port=20000+(index%30000); outbound["tag"]="proxy"
 cfg={"log":{"loglevel":"error"},"inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth","udp":False}}],"outbounds":[outbound,{"protocol":"freedom","tag":"direct"}]}
 with tempfile.TemporaryDirectory(prefix="bk-xray-") as td:
  cp=Path(td)/"config.json"; cp.write_text(json.dumps(cfg)); log_file=open(Path(td)/"xray.log","w+")
  proc=subprocess.Popen([str(XRAY),"run","-c",str(cp)],stdout=log_file,stderr=subprocess.STDOUT)
  try:
   ready=False; deadline=time.monotonic()+6
   while time.monotonic()<deadline:
    if proc.poll() is not None:
     log_file.flush(); log_file.seek(0); detail=log_file.read().strip()[-500:]
     raise RuntimeError("Xray failed to start: "+(detail or "no diagnostic output"))
    try:
     with socket.create_connection(("127.0.0.1",port),timeout=.2): ready=True; break
    except OSError: time.sleep(.1)
   if not ready: raise TimeoutError("SOCKS startup timeout")
   samples=[]; country="ZZ"
   for sample in range(3):
    err="tunneled HTTP failed"; success=False
    for attempt in range(RETRIES+1):
     cmd=["curl","--silent","--show-error","--fail","--proxy",f"socks5h://127.0.0.1:{port}","--connect-timeout","5","--max-time",str(TUNNEL_TIMEOUT),"-w","\n__TOTAL__:%{time_total}",TEST_URL]
     r=subprocess.run(cmd,capture_output=True,text=True,timeout=TUNNEL_TIMEOUT+3)
     if r.returncode==0 and "__TOTAL__:" in r.stdout:
      body,elapsed=r.stdout.rsplit("\n__TOTAL__:",1); fields=dict(x.split("=",1) for x in body.splitlines() if "=" in x)
      detected=fields.get("loc","").upper()
      if not re.fullmatch(r"[A-Z]{2}",detected): detected="ZZ"
      if country not in ("ZZ",detected) and detected!="ZZ": raise RuntimeError("egress country changed between samples")
      if detected!="ZZ": country=detected
      samples.append(float(elapsed)*1000); success=True; break
     err=(r.stderr.strip() or f"curl exit {r.returncode}")[-250:]
     if attempt<RETRIES: time.sleep(.4)
    if not success: raise RuntimeError(err)
   return country,statistics.median(samples)
  finally:
   proc.terminate()
   try: proc.wait(timeout=2)
   except subprocess.TimeoutExpired: proc.kill(); proc.wait()
   log_file.close()
def label(line,scheme,name,country,cf):
 suffix=f"-{country} {FLAGS.get(country,country_flag(country))}"+("-CF" if cf else "")
 if scheme=="vmess":
  obj=json.loads(b64(line.split("://",1)[1].split("#",1)[0]).decode("utf-8-sig")); obj["ps"]=(name_clean(obj.get("ps",""))+suffix)[:120]
  return "vmess://"+base64.b64encode(json.dumps(obj,separators=(",",":"),ensure_ascii=False).encode()).decode()
 return line.split("#",1)[0]+"#"+urllib.parse.quote((name or "Proxy")+suffix,safe="")
def main():
 if not SOURCE.exists() or not XRAY.exists(): raise SystemExit("Missing BlueKnight.txt or cached Xray binary")
 OUT.mkdir(exist_ok=True)
 for p in OUT.iterdir():
  if p.is_file(): p.unlink()
 lines=[s.strip() for s in SOURCE.read_text(encoding="utf-8-sig").splitlines() if s.strip() and "://" in s]
 nets=cidrs(); fails={"parse":[],"tcp":[],"tunnel":[]}; normal=[]; cloud=[]; parsed=[]
 for n,line in enumerate(lines,1):
  try:
   out,host,nm,port,scheme=parse(line); parsed.append((n,line,out,host,nm,port,scheme))
  except Exception as e: fails["parse"].append(f"{line}\t{type(e).__name__}: {e}")
 def run(item):
  n,line,out,host,nm,port,scheme=item
  try: tcp(host,port)
  except Exception as e: return "tcp",line,f"{type(e).__name__}: {e}"
  cf=is_cf(host,nets)
  try:
   country,ms=probe(out,n); return "ok",(country,ms,label(line,scheme,nm,country,cf),cf)
  except Exception as e: return "tunnel",line,f"{type(e).__name__}: {e}"
 with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as ex:
  fs=[ex.submit(run,x) for x in parsed]
  for i,f in enumerate(concurrent.futures.as_completed(fs),1):
   stage,*data=f.result()
   if stage=="ok":
    row=data[0]; (cloud if row[3] else normal).append(row[:3])
   else: fails[stage].append(f"{data[0]}\t{data[1]}")
   if i%50==0 or i==len(fs): print(f"Processed {i}/{len(fs)}",flush=True)
 normal.sort(key=lambda x:(x[0],x[1])); cloud.sort(key=lambda x:(x[0],x[1]))
 (OUT/"working.txt").write_text("\n".join(x[2] for x in normal)+("\n" if normal else ""))
 (OUT/"cloudflare.txt").write_text("\n".join(x[2] for x in cloud)+("\n" if cloud else ""))
 for stage,rows in fails.items(): (OUT/f"failed-{stage}.txt").write_text("\n".join(rows)+("\n" if rows else ""))
 summary={"input":len(lines),"parsed":len(parsed),"working":len(normal),"cloudflare":len(cloud),"failed_parse":len(fails["parse"]),"failed_tcp":len(fails["tcp"]),"failed_tunnel":len(fails["tunnel"]),"workers":WORKERS}
 (OUT/"summary.json").write_text(json.dumps(summary,indent=2)); print(json.dumps(summary),flush=True)
if __name__=="__main__": main()
