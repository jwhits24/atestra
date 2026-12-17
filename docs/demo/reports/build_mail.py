import json, glob, os, email, datetime
from email import policy
OUT=os.environ["WORK"]+"/out"; mails=[]
for f in sorted(glob.glob(OUT+"/mail/*.eml")):
    m=email.message_from_bytes(open(f,'rb').read(),policy=policy.default)
    body=m.get_body(preferencelist=('plain',)).get_content()
    atts=[(p.get_filename(),len(p.get_content() if isinstance(p.get_content(),bytes) else p.get_content().encode())) for p in m.iter_attachments()]
    t=float(os.path.basename(f)[:-4])
    mails.append({"subject":m["Subject"],"from":m["From"],"to":m["To"],"t":datetime.datetime.fromtimestamp(t,datetime.timezone.utc).strftime("%H:%M"),"body":body,"atts":atts})
    for p in m.iter_attachments():
        if p.get_filename().endswith(".html"): open(os.environ["WORK"]+"/report.html","w").write(p.get_content())
open(os.environ["WORK"]+"/mail.html","w").write(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),"mail.tpl.html")).read().replace("__DATA__",json.dumps(mails).replace("</","<\\/")))
print(len(mails))
