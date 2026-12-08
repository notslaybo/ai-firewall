from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).parent))
from report_content import PAGES, WORKS
from visual_pages import VISUALS
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn

OUT=Path(__file__).resolve().parents[1]/'output'
OUT.mkdir(exist_ok=True)
doc=Document()
s=doc.sections[0]
s.page_width=Inches(8.5);s.page_height=Inches(11)
s.top_margin=s.bottom_margin=s.left_margin=s.right_margin=Inches(1)
s.header_distance=Inches(.5);s.footer_distance=Inches(.5)
for name in ['Normal','Title','Heading 1','Heading 2']:
 st=doc.styles[name];st.font.name='Times New Roman';st.font.size=Pt(12);st.font.color.rgb=RGBColor(0,0,0)
 rfonts=st.element.get_or_add_rPr().rFonts
 for attr in list(rfonts.attrib):
  if 'Theme' in attr: del rfonts.attrib[attr]
 for tag in ['ascii','hAnsi','cs','eastAsia']:rfonts.set(qn('w:'+tag),'Times New Roman')
 st.paragraph_format.line_spacing=2
 st.paragraph_format.space_before=Pt(0);st.paragraph_format.space_after=Pt(0)
 st.paragraph_format.widow_control=True
normal=doc.styles['Normal'];normal.paragraph_format.first_line_indent=Inches(.5)
for name in ['Title','Heading 1','Heading 2']:
 doc.styles[name].paragraph_format.first_line_indent=Inches(0)
 doc.styles[name].paragraph_format.keep_with_next=True
 doc.styles[name].font.bold=(name=='Heading 1')
 doc.styles[name].font.italic=False
header=s.header.paragraphs[0]
header.alignment=WD_ALIGN_PARAGRAPH.RIGHT
header.paragraph_format.first_line_indent=Inches(0)
header.paragraph_format.line_spacing=1
header.add_run('Linsey et al. ')
fld=OxmlElement('w:fldSimple');fld.set(qn('w:instr'),'PAGE')
r=OxmlElement('w:r');t=OxmlElement('w:t');t.text='1';r.append(t);fld.append(r);header._p.append(fld)
for name in ['Jaydon Linsey and Arianna Bell','Peyton Bethune and Chiemela Uzoigwe','Majesty Milligan','16 November 2026']:
 p=doc.add_paragraph(name);p.paragraph_format.first_line_indent=Inches(0)
p=doc.add_paragraph('AI Firewall Prototype Technical Documentation','Title');p.alignment=WD_ALIGN_PARAGRAPH.CENTER

def paragraph(text):
 import re
 p=doc.add_paragraph()
 pattern=r'(Adaptive AI Firewall|Adaptive Firewalls|30 September 2026|9 October 2026|16 November 2026)'
 for chunk in re.split(pattern,text):
  run=p.add_run(chunk)
  if chunk in ['Adaptive AI Firewall','Adaptive Firewalls']:run.italic=True
  if chunk in ['30 September 2026','9 October 2026','16 November 2026'] and text.startswith(chunk):run.bold=True
 return p

for i,(heading,body) in enumerate(PAGES):
 if i in VISUALS:body=VISUALS[i][2]
 if i:
  p=doc.add_paragraph(heading,'Heading 1');p.paragraph_format.page_break_before=True
 if i in VISUALS:
  figure,caption,_=VISUALS[i]
  p=doc.add_paragraph();p.paragraph_format.first_line_indent=Inches(0);p.paragraph_format.line_spacing=1
  p.paragraph_format.keep_with_next=True
  p.add_run().add_picture(str(Path(__file__).parent/'figures'/(figure+'.png')),width=Inches(6.5))
  p=doc.add_paragraph(caption);p.paragraph_format.first_line_indent=Inches(0)
  p.paragraph_format.keep_with_next=True
 for text in body.split('\n\n'):
  p=paragraph(text)
  if i==3:
   for run in p.runs:
    pass

WORKS.sort(key=lambda item: ('L' if item[0].startswith('Liu') else 'S' if item[0].startswith('Scikit') else 'T') + (item[0].split('. ',1)[1].lstrip('“') if item[0].startswith(('Team','———')) else item[0]))
seen_team=False
for k,(entry,other) in enumerate(WORKS):
 if entry.startswith(('Team Down South.','———.')):
  entry=entry.split('. ',1)[1]
  WORKS[k]=(('———. ' if seen_team else 'Team Down South. ')+entry,other)
  seen_team=True
for part in range(2):
 p=doc.add_paragraph('Works Cited' if part==0 else 'Works Cited Continued','Title');p.alignment=WD_ALIGN_PARAGRAPH.CENTER;p.paragraph_format.page_break_before=True
 for entry,_ in WORKS[part*6:(part+1)*6]:
  p=doc.add_paragraph(entry)
  p.paragraph_format.first_line_indent=Inches(-.5)
  p.paragraph_format.left_indent=Inches(.5)
  p.paragraph_format.keep_together=True
  for title in ['2008 Eighth IEEE International Conference on Data Mining','Scikit-learn Documentation','Adaptive Firewalls.','Adaptive AI Firewall Demonstration Report.','AI Firewall Prototype']:
   if title in p.text:
    text=p.text;p.clear()
    parts=text.split(title)
    for k,chunk in enumerate(parts):
     p.add_run(chunk)
     if k<len(parts)-1:p.add_run(title).italic=True
    break

for element in list(doc.element.iter(qn('w:pBdr'))) + list(doc.styles.element.iter(qn('w:pBdr'))):
 element.getparent().remove(element)
for style in doc.styles:
 if style.type == 1 and style.name in ['Normal','Title','Heading 1','Heading 2']:
  style.paragraph_format.space_before=Pt(0);style.paragraph_format.space_after=Pt(0)
doc.core_properties.title='AI Firewall Prototype Technical Documentation'
doc.core_properties.author='Jaydon Linsey; Arianna Bell; Peyton Bethune; Chiemela Uzoigwe; Majesty Milligan'
doc.core_properties.subject='Team Down South AI and cybersecurity prototype with research, progress, evaluation, and improvements'
doc.save(OUT/'Team_Down_South_AI_Firewall_Technical_Documentation_Illustrated.docx')
print('Content words:',sum(len(body.split()) for _,body in PAGES))
print('Words by page:',[len(body.split()) for _,body in PAGES])
print(OUT)
