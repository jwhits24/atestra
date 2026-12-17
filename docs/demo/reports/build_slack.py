import json, glob, os, html, re, datetime
OUT=os.environ["WORK"]+"/out"
msgs=[]
for f in sorted(glob.glob(OUT+"/slack/*.json")):
    t=float(os.path.basename(f)[:-5]); msgs.append({"t":datetime.datetime.fromtimestamp(t,datetime.timezone.utc).strftime("%H:%M"),"text":json.load(open(f))["text"]})
calls=[l.split(" ",2) for l in open(os.environ["WORK"]+"/sim.log").read().splitlines() if l.split(" ")[0] in ("allow","deny","ask")]
data={"msgs":msgs,"calls":calls}
page=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"slack.tpl.html")).read().replace("__DATA__",json.dumps(data).replace("</","<\\/"))
open(os.environ["WORK"]+"/slack.html","w").write(page)
print(len(msgs),len(calls))
