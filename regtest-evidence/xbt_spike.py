#!/usr/bin/env python3
import json, subprocess, time, sys, urllib.request, base64, os

B="/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107"
D="/home/start9packaging/deepseek/xbt-spike-%d" % os.getpid()
RPCPORT=18573
PORT=18574

def rpc(method, params=None):
    if params is None: params=[]
    body=json.dumps({"jsonrpc":"1.0","id":"x","method":method,"params":params}).encode()
    req=urllib.request.Request("http://127.0.0.1:%d/"%RPCPORT, data=body,
        headers={"content-type":"text/plain","authorization":"Basic "+base64.b64encode(b"r:r").decode()})
    r=json.load(urllib.request.urlopen(req))
    if r.get("error"): raise RuntimeError("%s: %s"%(method,r["error"]))
    return r["result"]

subprocess.run(["rm","-rf",D]); os.makedirs(D)
subprocess.run([B+"/bitcoind","-regtest","-daemon","-datadir="+D,
    "-blake2b_headline=spike","-testactivationheight=blake2b@20",
    "-rpcuser=r","-rpcpassword=r","-fallbackfee=0.0001",
    "-rpcport=%d"%RPCPORT,"-port=%d"%PORT,"-listen=0"],
    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(5)

bci = rpc("getblockchaininfo")
print("chain:", bci["chain"])
print("FULL getblockchaininfo (softforks shown separately):")
print(json.dumps({k:v for k,v in bci.items() if k!="softforks"}, indent=1))
print("softforks:", json.dumps(bci.get("softforks"), indent=1))

di = rpc("getdeploymentinfo")
print("deployment names:", list(di.get("deployments",{}).keys()))

rpc("createwallet", ["test"])
addr = rpc("getnewaddress")
print("mining 130 blocks to", addr)
rpc("generatetoaddress",[130,addr])
print("blocks:", rpc("getblockcount"))

h19= rpc("getblockheader",[rpc("getblockhash",[19]),False])
h20= rpc("getblockheader",[rpc("getblockhash",[20]),False])
print("blk19 bytes:", len(h19)//2, "hv:", rpc("getblockheader",[rpc("getblockhash",[19])]).get("header_version"))
print("blk20 bytes:", len(h20)//2, "hv:", rpc("getblockheader",[rpc("getblockhash",[20])]).get("header_version"))

di = rpc("getdeploymentinfo")
print("AFTER MINING deployment names:", list(di.get("deployments",{}).keys()))
for k,v in di.get("deployments",{}).items():
    if "blake" in k.lower() or "pow" in k.lower() or "unified" in k.lower():
        print("  match",k,"=",v)

dest = rpc("getnewaddress")
tx = rpc("sendtoaddress",[dest,1.0])
rpc("generatetoaddress",[1,addr])
print("txid:", tx)
txj = rpc("getrawtransaction",[tx,True])
w = txj["vin"][0].get("txinwitness")
print("witness items:", len(w) if w else None)
if w:
    print("sig hex:", w[0])
    print("sig last byte:", w[0][-2:])

rpc("stop")
print("DONE")
