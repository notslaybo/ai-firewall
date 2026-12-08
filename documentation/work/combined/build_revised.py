from pathlib import Path
import sys,re
sys.path.insert(0,str(Path(__file__).parent))
from content_revised import PAGES,FIGURES,REFS
from docx import Document
from docx.shared import Inches,Pt,RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH,WD_TAB_ALIGNMENT,WD_TAB_LEADER
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'output';OUT.mkdir(exist_ok=True)
d=Document();s=d.sections[0]
s.page_width=Inches(8.5);s.page_height=Inches(11)
s.top_margin=s.bottom_margin=s.left_margin=s.right_margin=Inches(1)
s.header_distance=Inches(.5)
for name in ['Normal','Title','Heading 1','Heading 2']:
 st=d.styles[name];st.font.name='Times New Roman';st.font.size=Pt(12);st.font.color.rgb=RGBColor(0,0,0)
 st.font.italic=False;st.font.bold=name in ['Heading 1','Heading 2']
 fonts=st.element.get_or_add_rPr().rFonts
 for a in list(fonts.attrib):
  if 'Theme' in a:del fonts.attrib[a]
 for tag in ['ascii','hAnsi','cs','eastAsia']:fonts.set(qn('w:'+tag),'Times New Roman')
 pf=st.paragraph_format;pf.line_spacing=1.5;pf.space_before=Pt(0);pf.space_after=Pt(0);pf.widow_control=True
 if name!='Normal':pf.keep_with_next=True;pf.first_line_indent=Inches(0)
d.styles['Normal'].paragraph_format.first_line_indent=Inches(.5)
h=s.header.paragraphs[0];h.alignment=WD_ALIGN_PARAGRAPH.RIGHT;h.paragraph_format.first_line_indent=Inches(0);h.paragraph_format.line_spacing=1
# Header contains only the page number.
f=OxmlElement('w:fldSimple');f.set(qn('w:instr'),'PAGE');h._p.append(f)
for name in ['Jaydon Linsey and Arianna Bell','Peyton Bethune and Chiemela Uzoigwe','Majesty Milligan','18 November 2026']:
 p=d.add_paragraph(name);p.paragraph_format.first_line_indent=Inches(0)
p=d.add_paragraph('Adaptive Firewalls Technical Report','Title');p.alignment=WD_ALIGN_PARAGRAPH.CENTER
for i,blocks in enumerate(PAGES):
 if i==1:
  p=d.add_paragraph('Contents','Heading 1');p.paragraph_format.page_break_before=True
  for j,page in enumerate(PAGES):
   if j<2:continue
   for heading,_ in page:
    p=d.add_paragraph(f'{heading}\t{j+1}')
    p.paragraph_format.first_line_indent=Inches(0)
    p.paragraph_format.tab_stops.add_tab_stop(Inches(6.5),WD_TAB_ALIGNMENT.RIGHT,WD_TAB_LEADER.DOTS)
  p=d.add_paragraph('References\t21');p.paragraph_format.first_line_indent=Inches(0);p.paragraph_format.tab_stops.add_tab_stop(Inches(6.5),WD_TAB_ALIGNMENT.RIGHT,WD_TAB_LEADER.DOTS)
  continue
 for k,(heading,text) in enumerate(blocks):
  p=d.add_paragraph(heading,'Heading 1')
  if i>1 and k==0:p.paragraph_format.page_break_before=True
  if k>0:p.paragraph_format.space_before=Pt(9)
  if i in FIGURES and k==0:
   figure,caption=FIGURES[i]
   p=d.add_paragraph();p.paragraph_format.first_line_indent=Inches(0);p.paragraph_format.line_spacing=1;p.paragraph_format.keep_with_next=True
   inline=p.add_run().add_picture(str(ROOT/'work/figures'/(figure+'.png')),width=Inches(6.5))
   inline._inline.docPr.set('descr',caption)
   p=d.add_paragraph(caption);p.paragraph_format.first_line_indent=Inches(0);p.paragraph_format.keep_with_next=True;p.paragraph_format.space_after=Pt(6)
  for para in text.split('\n\n'):
   p=d.add_paragraph(para)
for part in range(2):
 p=d.add_paragraph('References' if part==0 else 'References Continued','Heading 1');p.paragraph_format.page_break_before=True
 for text in REFS[part*6:(part+1)*6]:
  p=d.add_paragraph(text);p.paragraph_format.left_indent=Inches(.3);p.paragraph_format.first_line_indent=Inches(-.3);p.paragraph_format.space_after=Pt(10);p.paragraph_format.keep_together=True
for el in list(d.styles.element.iter(qn('w:pBdr')))+list(d.element.iter(qn('w:pBdr'))):el.getparent().remove(el)
d.core_properties.title='Adaptive Firewalls Technical Report'
d.core_properties.author='Jaydon Linsey; Arianna Bell; Peyton Bethune; Chiemela Uzoigwe; Majesty Milligan'
d.core_properties.subject='Combined team report with AI and cybersecurity research, prototype implementation, measured results, and progress'
path=OUT/'Team_Down_South_Adaptive_Firewalls_Revised_20_Content_Pages.docx';d.save(path)
print('Saved',path)
print('Words by intended page', [sum(len(t.split()) for _,t in page) for page in PAGES])
