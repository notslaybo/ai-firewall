from pathlib import Path
import subprocess
from reportlab.pdfgen import canvas
from reportlab.lib.colors import HexColor, white, black
OUT=Path(__file__).parent/'figures'
POP='/Users/jaybo/.cache/codex-runtimes/codex-primary-runtime/dependencies/bin/override/pdftoppm'
BLUE='#1e506a';TEAL='#167d82';GRAY='#686868'
def start(name,h):
 return canvas.Canvas(str(OUT/(name+'.pdf')),pagesize=(468,h))
def text(c,x,y,s,size=10,align='left',color='#111111',bold=False):
 c.setFillColor(HexColor(color));c.setFont('Helvetica-Bold' if bold else 'Helvetica',size)
 fn={'left':c.drawString,'center':c.drawCentredString,'right':c.drawRightString}[align]
 lines=s.split('\n')
 for i,line in enumerate(lines):fn(x,y-i*(size+3),line)
def line(c,a,b,color=GRAY,dash=False):
 c.setStrokeColor(HexColor(color));c.setLineWidth(1.2);c.setDash(3,2) if dash else c.setDash();c.line(*a,*b)
def arrow(c,a,b):
 import math
 line(c,a,b);angle=math.atan2(b[1]-a[1],b[0]-a[0]);d=5
 for off in [-.5,.5]:line(c,b,(b[0]-d*math.cos(angle+off),b[1]-d*math.sin(angle+off)))
def box(c,x,y,w,h,label):
 c.setStrokeColor(HexColor(BLUE));c.setFillColor(HexColor('#f1f5f6'));c.roundRect(x,y,w,h,5,fill=1,stroke=1)
 n=label.count('\n');text(c,x+w/2,y+h/2+(n*6)-3,label,10,'center')
def save(c,name):
 c.showPage();c.save();subprocess.run([POP,'-scale-to','1800','-singlefile','-png',str(OUT/(name+'.pdf')),str(OUT/name)],check=True,capture_output=True)
c=start('timeline',155)
line(c,(8,25),(8,135),TEAL)
for y,date,label in [(128,'30 Sep. 2026','Planning folder\nRequirements and proposed architecture'),(78,'9 Oct. 2026','Submitted demonstration report\nSynthetic evaluation and terminal alerts'),(28,'16 Nov. 2026','Interactive prototype\nDashboard, review controls, readable evidence')]:
 c.setFillColor(HexColor(TEAL));c.circle(8,y,3,fill=1,stroke=0);text(c,23,y-3,date,10,bold=True);text(c,150,y+3,label)
save(c,'timeline')
c=start('architecture',165)
for x,label in [(2,'Synthetic CSV\nflow records'),(164,'Six traffic\nfeatures'),(326,'Isolation Forest\nscore and cutoff')]:box(c,x,107,138,43,label)
arrow(c,(142,128),(161,128));arrow(c,(304,128),(323,128));arrow(c,(395,105),(395,79))
for x,label in [(326,'Alert and\nhuman review'),(164,'Approved\nsimulated rule'),(2,'Undo or\nexpiry')]:box(c,x,32,138,43,label)
arrow(c,(324,53),(305,53));arrow(c,(162,53),(143,53));text(c,234,6,'Python backend and SQLite records; no packet enforcement',9,'center');save(c,'architecture')
c=start('partitions',150)
for x in [0,40,80,120,160]:
 xx=90+x*2;line(c,(xx,27),(xx,138),'#dddddd');text(c,xx,13,str(x),9,'center')
for y,label,value,color in [(115,'Training',120,BLUE),(77,'Validation',40,TEAL),(39,'Final test',40,GRAY)]:
 text(c,78,y+3,label,10,'right');c.setFillColor(HexColor(color));c.rect(90,y,value*2,20,fill=1,stroke=0);text(c,95+value*2,y+5,f'{value} windows',10)
text(c,255,0,'Five-minute source windows',9,'center');save(c,'partitions')
c=start('results',175)
for i,(label,color) in enumerate([('Correct alerts',BLUE),('False alerts',TEAL),('Missed suspicious',GRAY)]):
 x=15+i*151;c.setFillColor(HexColor(color));c.rect(x,157,9,9,fill=1,stroke=0);text(c,x+14,157,label,9)
for value in [0,8,16,24]:
 y=35+value*4.3;line(c,(30,y),(455,y),'#dddddd');text(c,23,y-3,str(value),9,'right')
for x,name,values in [(105,'Isolation Forest',[16,0,0]),(255,'Tuned count rule',[16,20,0]),(405,'Fixed count >20',[0,8,16])]:
 for offset,value,color in zip([-24,0,24],values,[BLUE,TEAL,GRAY]):
  c.setFillColor(HexColor(color));c.rect(x+offset-9,35,18,value*4.3,fill=1,stroke=0);text(c,x+offset,39+value*4.3,str(value),9,'center')
 text(c,x,16,name,10,'center')
text(c,234,0,'Counts across 40 held-out synthetic test windows',9,'center');save(c,'results')
c=start('lifecycle',155)
text(c,234,142,'Only approval activates a simulated rule',10,'center')
for x,y,label in [(4,73,'Proposed'),(180,73,'Active'),(354,100,'Reversed'),(354,22,'Expired'),(4,6,'Rejected')]:box(c,x,y,110,36,label)
arrow(c,(116,91),(178,91));text(c,148,102,'approve',9,'center');arrow(c,(292,99),(352,118));text(c,319,125,'undo',9,'center');arrow(c,(292,82),(352,42));text(c,320,48,'time limit',9,'center');arrow(c,(59,71),(59,44));text(c,69,54,'reject',9);save(c,'lifecycle')
c=start('score',128)
cutoff=.6361;score=.6776
for v in [0,.2,.4,.6,.8]:
 x=30+v*500;text(c,x,22,str(v),9,'center')
c.setFillColor(HexColor(BLUE));c.rect(30,55,score*500,22,fill=1,stroke=0)
x=30+cutoff*500;line(c,(x,42),(x,98),TEAL,True);text(c,x-4,104,'Cutoff 0.6361',10,'right',TEAL)
text(c,463,89,'Score 0.6776',10,'right');text(c,463,48,'6.5% above cutoff',10,'right');text(c,234,2,'Model score is not attack probability or severity',10,'center');save(c,'score')
print('Created six report figures')
