from zipfile import ZipFile, ZIP_DEFLATED
from lxml import etree as E
from pathlib import Path
p=Path('documentation/output/Team_Down_South_Adaptive_Firewalls_Revised_20_Content_Pages.docx')
with ZipFile(p) as z: entries={n:z.read(n) for n in z.namelist()}
root=E.fromstring(entries['word/document.xml']);ns={'w':'http://schemas.openxmlformats.org/wordprocessingml/2006/main'}
w='{'+ns['w']+'}'
paras=root.findall('.//w:body/w:p',ns)
text=lambda p: ''.join(p.itertext()) if False else ''.join(p.xpath('.//w:t/text()',namespaces=ns))
headings={}
for par in paras:
 style=par.find('w:pPr/w:pStyle',ns)
 if style is not None and style.get(w+'val')=='Heading1': headings[text(par)]=par
links=0
for par in paras:
 if par.find('.//w:tab',ns) is None: continue
 # TOC text concatenates title and page number, since tab is an element.
 title=text(par)
 candidates=[k for k in headings if title.startswith(k) and title[len(k):].isdigit()]
 if not candidates: continue
 name=max(candidates,key=len); target=headings[name]; bid=str(1000+links); anchor='section_'+str(links+1)
 start=E.Element(w+'bookmarkStart',{w+'id':bid,w+'name':anchor})
 end=E.Element(w+'bookmarkEnd',{w+'id':bid})
 target.insert(1 if target.find('w:pPr',ns) is not None else 0,start);target.append(end)
 link=E.Element(w+'hyperlink',{w+'anchor':anchor,w+'history':'1'})
 for child in list(par):
  if child.tag!=w+'pPr':par.remove(child);link.append(child)
 par.append(link);links+=1
assert links==23,links
entries['word/document.xml']=E.tostring(root,xml_declaration=True,encoding='UTF-8',standalone=True)
with ZipFile(p,'w',ZIP_DEFLATED) as z:
 for n,b in entries.items():z.writestr(n,b)
print('Linked',links,'contents entries to section bookmarks.')
