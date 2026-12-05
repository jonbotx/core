#!/usr/bin/env python3
import json, subprocess, time, os, urllib.request, base64

B="/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107"
D="/home/start9packaging/deepseek/xbt-spike2-%d" % os.getpid()
RPCPORT=18583; PORT=18584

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
    "-rdtsexpiry=2000000000",
    "-rpcuser=r","-rpcpassword=r","-fallbackfee=0.0001","-txindex=1",
    "-rpcport=%d"%RPCPORT,"-port=%d"%PORT,"-listen=0"],
    stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
time.sleep(5)

rpc("createwallet",["test"])
addr = rpc("getnewaddress")
rpc("generatetoaddress",[130,addr])

print("== getdeploymentinfo TOP-LEVEL keys ==")
di = rpc("getdeploymentinfo")
print("top keys:", list(di.keys()))
print("blake2b:", json.dumps(di.get("blake2b")))
print("reduced_data:", json.dumps(di.get("deployments",{}).get("reduced_data")))
print("deployments names:", list(di["deployments"].keys()))

print("\n== header versions ==")
for h in (19,20):
    bh=rpc("getblockhash",[h])
    print("blk%d bytes=%d header_version=%s" % (h, len(rpc("getblockheader",[bh,False]))//2,
          rpc("getblockheader",[bh]).get("header_version")))

print("\n== wallet tx post-activation ==")
dest = rpc("getnewaddress")
tx = rpc("sendtoaddress",[dest,1.0])
rpc("generatetoaddress",[1,addr])
wit = rpc("getrawtransaction",[tx,True])["vin"][0]["txinwitness"]
print("txid:", tx, "witness items:", len(wit), "sig last byte:", wit[0][-2:])
print("raw gettransaction hex type byte:", rpc("gettransaction",[tx])["hex"])

print("\n== what happens if I send a NON-unified (legacy) sig post-fork? ==")
# construct raw tx with a legacy-signed input via signrawtransactionwithwallet changing the type byte to 01
info = rpc("gettransaction",[tx])
raw = info["hex"]
dec = rpc("decoderawtransaction",[raw])
# flip the sighash byte in the raw tx: last byte of the witness sig is 21 -> 01
idx = raw.rfind("21")  # crude but the sig tail is 21 hex
tampered = raw[:idx] + "01" + raw[idx+2:]
res = rpc("sendrawtransaction",[tampered])
print("tampered sendrawtransaction result:", json.dumps(res)[:300])

print("\nDONE")
rpc("stop")
