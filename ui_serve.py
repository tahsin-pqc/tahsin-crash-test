import sys; sys.path.insert(0,"/tmp/t2/ct")
import uvicorn,os; from tahsin_ct.api import create_app
d="/tmp/t2/uidemo"; os.makedirs(d,exist_ok=True)
uvicorn.run(create_app(d+"/t.db",d+"/k","/tmp/t2/ossl/bin/openssl","/tmp/t2/ossl/lib",d+"/w"),port=8765)
