#!/usr/bin/env python3
import json, subprocess, time, os, urllib.request, base64

B="/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107"
D="/home/start9packaging/deepseek/xbt-spike4-%d" % os.getpid()
RPCPORT=18603; PORT=18604

def rpc(method, params=None):
    if params is None: params=[]
    body=json.dumps({"jsonrpc":"1.0","id":"x","method":method,"params":params}).encode()
    req=urllib.request.Request("http://127.0.0.1:%d/"%RPCPORT, data=body,
        headers={"content-type":"text/plain","authorization":"Basic "+base64.b64encode(b"r:r").decode()})
    try:
        r=json.load(urllib.request.urlopen(req))
    except urllib.error.HTTPError as e:
        return {"__error__": e.read().decode()}
    if r.get("error"): return {"__error__": r["error"]}
    return r["result"]

subprocess.run(["rm","-rf",D]); os.makedirs(D)
subprocess.run([B+"/bitcoind","-regtest","-daemon","-datadir="+D,
    "-blake2b_headline=spike","-testactivationheight=blake2b@20",
    "-rpcuser=r","-rpcpassword=r","-fallbackfee=0.0001","-txindex=1","-addresstype=bech32",
    "-rpcport=%d"%RPCPORT,"-port=%d"%PORT,"-listen=0"],
    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(5)

rpc("createwallet",["test"])
addr = rpc("getnewaddress")
rpc("generatetoaddress",[130,addr])
rpc("settxfee",[0.00001])

u = rpc("listunspent",[1])
out = rpc("getnewaddress")
raw = rpc("createrawtransaction",[[{"txid":u[0]["txid"],"vout":u[0]["vout"]}], [{out:0.1}]])
fund = rpc("fundrawtransaction",[raw])["hex"]

def sig_type(hexstr):
    d = rpc("decoderawtransaction",[hexstr])
    w = d["vin"][0].get("txinwitness")
    return w[0][-2:] if w else None

for ht in ("ALL", "NONE", "SINGLE", "DEFAULT"):
    s = rpc("signrawtransactionwithwallet",[fund, [], ht])
    if s.get("complete"):
        t = sig_type(s["hex"])
        acc = rpc("testmempoolaccept",[[s["hex"]]])
        ok = acc[0].get("allowed") if isinstance(acc,list) else acc
        print("sighashtype=%-8s -> sig tail=%s  allowed=%s %s" % (ht, t, ok, json.dumps(acc)[:120]))
    else:
        print("sighashtype=%-8s -> sign failed %s" % (ht, json.dumps(s)[:160]))

print("\n== coinbase maturity / long_coinbase_maturity ==")
di = rpc("getdeploymentinfo")
print("long_coinbase_maturity:", json.dumps(di["deployments"].get("long_coinbase_maturity")))
print("blake2b:", json.dumps(di.get("blake2b")))
# how many blocks until a coinbase is spendable?
print("blockchaininfo blocks:", rpc("getblockcount"))

print("\n== push limit: witness item > 256 bytes (RDTS) ==")
# Try an OP_RETURN with a 250-byte push and a 260-byte push via data output
for n in (250, 260):
    o2 = rpc("getnewaddress")
    r2 = rpc("createrawtransaction",[[{"txid":u[0]["txid"],"vout":u[0]["vout"]}],[{"data":"01"*n},{o2:0.1}]])
    if "__error__" in r2:
        print("data %d bytes -> createraw failed %s" % (n, json.dumps(r2)[:120])); continue
    f2 = rpc("fundrawtransaction",[r2])
    if "__error__" in f2:
        print("data %d bytes -> fundraw failed %s" % (n, json.dumps(f2)[:120])); continue
    s2 = rpc("signrawtransactionwithwallet",[f2["hex"]])
    if s2.get("complete"):
        acc = rpc("testmempoolaccept",[[s2["hex"]]])
        print("data %d bytes -> %s" % (n, json.dumps(acc)[:200]))
    else:
        print("data %d bytes -> sign failed %s" % (n, json.dumps(s2)[:160]))

print("\nDONE")
rpc("stop")
