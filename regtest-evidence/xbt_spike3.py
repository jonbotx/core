#!/usr/bin/env python3
import json, subprocess, time, os, urllib.request, base64

B="/home/start9packaging/from-codex-ln-stuff/swap-development-lab-build-20261107"
D="/home/start9packaging/deepseek/xbt-spike3-%d" % os.getpid()
RPCPORT=18593; PORT=18594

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
print("coinbase addr:", addr)
rpc("generatetoaddress",[130,addr])

dest = rpc("getnewaddress")
tx = rpc("sendtoaddress",[dest,1.0])
rpc("generatetoaddress",[1,addr])
print("txid:", tx)
dec = rpc("getrawtransaction",[tx,True])
print("vin[0] type:", dec["vin"][0].get("scriptSig",{}).get("type"))
print("has witness:", "txinwitness" in dec["vin"][0])
if "txinwitness" in dec["vin"][0]:
    w = dec["vin"][0]["txinwitness"]
    print("witness items:", len(w), "sig:", w[0], "last byte:", w[0][-2:])

print("\n== try to sign the SAME spend with legacy SIGHASH_ALL via signrawtransactionwithwallet ==")
# Build an unsigned tx by funding and using createrawtransaction
u = rpc("listunspent",[1])
print("num utxos:", len(u) if isinstance(u,list) else u)
if isinstance(u,list) and u:
    out = rpc("getnewaddress")
    raw = rpc("createrawtransaction",[[{"txid":u[0]["txid"],"vout":u[0]["vout"]}], [{out:0.5}]])
    signed = rpc("signrawtransactionwithwallet",[raw])
    print("signed complete:", signed.get("complete"))
    print("signed hex tail context:", signed.get("hex","")[-40:])

print("\n== RDTS output limit: try a 40-byte OP_RETURN, then an 84-byte one ==")
for n in (40, 84):
    out = rpc("getnewaddress")
    raw = rpc("createrawtransaction",[[{"txid":u[0]["txid"],"vout":u[0]["vout"]}],
              [{"data": "00"*n}, {out:0.5}]]) if isinstance(u,list) and u else None
    if raw and "__error__" not in raw:
        signed = rpc("signrawtransactionwithwallet",[raw])
        if signed.get("complete"):
            res = rpc("sendrawtransaction",[signed["hex"]])
            print("OP_RETURN %d bytes -> %s" % (n, json.dumps(res)[:160]))
        else:
            print("OP_RETURN %d bytes -> signing failed: %s" % (n, json.dumps(signed)[:160]))
    else:
        print("createrawtransaction %d failed: %s" % (n, json.dumps(raw)[:160]))

print("\nDONE")
rpc("stop")
