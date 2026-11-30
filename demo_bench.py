import json, sys
from tahsin_ct.bench import *; from tahsin_ct.runner import Tool; from tahsin_ct.compat import Engine
t = Tool("/tmp/t2/ossl/bin/openssl", "/tmp/t2/ossl/lib"); e = Engine(t, "/tmp/ev-demo"); c = e.certs()
runs = []
for i in range(2):
    r = Bench(t, iterations=40, warmup=3, conditions={"note": "idle sandbox"}).run_suite(certdir=c, handshakes=[("X25519","ec"),("X25519MLKEM768","ec"),("MLKEM768","ec"),("X25519MLKEM768","dsa")]); runs.append(r)
json.dump(runs, open("bench_runs.json","w"), indent=1)
b = runs[0]["baseline"]["wall_ms"]["median"]
print("baseline spawn median ms", b, runs[1]["baseline"]["wall_ms"]["median"])
print(f'{"op":42} {"run1 net ms":>11} {"run2 net ms":>11} {"cpu ms":>7} {"rssMB":>6} {"fail":>4}')
for x, y in zip(runs[0]["results"], runs[1]["results"]):
    print(f'{x["op"]:42} {x["wall_ms"]["median"]-b:11.2f} {y["wall_ms"]["median"]-runs[1]["baseline"]["wall_ms"]["median"]:11.2f} {x["cpu_ms"]["median"]:7.1f} {x["rss_kb_max"]/1024:6.1f} {x["failures"]:4}')
print(compare(runs[0], runs[1]))
