import subprocess,time,json,urllib.request,sys
from playwright.sync_api import sync_playwright
srv=subprocess.Popen([sys.executable,"/tmp/t2/ui_serve.py"],stdout=open("/tmp/t2/ui.log","w"),stderr=subprocess.STDOUT); time.sleep(4)
B="http://127.0.0.1:8765"
def post(p,b,h={}): 
    r=urllib.request.Request(B+p,json.dumps(b).encode(),{"content-type":"application/json",**h}); return json.load(urllib.request.urlopen(r))
try:
    post("/orgs",{"name":"demo","admin_email":"demo@example.test","admin_password":"correct-horse-battery"})
    with sync_playwright() as p:
        br=p.chromium.launch(executable_path="/usr/bin/google-chrome",args=["--no-sandbox"]); pg=br.new_page(viewport={"width":1100,"height":900})
        pg.goto(B+"/ui/"); pg.screenshot(path="/tmp/t2/ui_1_login.png")
        pg.fill("input[placeholder=email]","demo@example.test"); pg.fill("input[placeholder=password]","correct-horse-battery"); pg.click("text=Sign in >> nth=-1")
        pg.wait_for_timeout(1500); pg.screenshot(path="/tmp/t2/dbg.png"); pg.wait_for_selector("h2:has-text(\"Projects\")"); pg.fill("input[placeholder='new project name']","demo-project"); pg.click("text=Create")
        pg.wait_for_selector("option:has-text('demo-project')",state='attached'); pg.select_option("select >> nth=0",label="demo-project")
        pg.set_input_files("input[type=file]","/tmp/t2/ct/samples/synthetic-webapp-cbom.json")
        pg.wait_for_selector("text=Dependency graph",timeout=15000)
        pg.click("text=Request compat suite"); pg.wait_for_selector("text=pending_approval")
        pg.click("text=Generate"); pg.wait_for_selector("text=executive_pdf",timeout=15000)
        pg.screenshot(path="/tmp/t2/ui_2_project.png",full_page=True); print("UI FLOW OK", pg.inner_text("main")[:400])
        br.close()
finally: srv.terminate()
