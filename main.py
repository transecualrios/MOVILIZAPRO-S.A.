import os, json, io
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, DateTime, JSON, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from openpyxl import Workbook

DB=os.getenv('DATABASE_URL','sqlite:///./movilizapro.db')
if DB.startswith('postgres://'): DB=DB.replace('postgres://','postgresql://',1)
if DB.startswith('postgresql://') and 'sslmode' not in DB: DB += ('&' if '?' in DB else '?')+'sslmode=require'
engine=create_engine(DB,connect_args={'check_same_thread':False} if DB.startswith('sqlite') else {},pool_pre_ping=True)
Session=sessionmaker(bind=engine,autoflush=False,autocommit=False)
Base=declarative_base()
MODULES=['propietarios','unidades','liquidaciones','pagos','descuentos','usuarios']
class Record(Base):
 __tablename__='records'; id=Column(Integer,primary_key=True); module=Column(String(40),index=True,nullable=False); data=Column(JSON,nullable=False,default=dict); created_at=Column(DateTime,default=lambda:datetime.now(timezone.utc)); updated_at=Column(DateTime,default=lambda:datetime.now(timezone.utc),onupdate=lambda:datetime.now(timezone.utc))
class Audit(Base):
 __tablename__='audit'; id=Column(Integer,primary_key=True); actor=Column(String(120),default='Administrador'); action=Column(String(80),nullable=False); module=Column(String(40),nullable=False); record_id=Column(Integer); detail=Column(Text,default=''); created_at=Column(DateTime,default=lambda:datetime.now(timezone.utc))
Base.metadata.create_all(engine)
# Cuenta principal visible en el módulo Usuarios; los demás módulos comienzan vacíos.
with Session() as _db:
 if not _db.query(Record).filter_by(module='usuarios').first():
  _db.add(Record(module='usuarios',data={'usuario':'Administrador principal','rol':'Administrador','permisos':'Todos los módulos','principal':True}))
  _db.commit()
app=FastAPI(title='MOVILIZAPRO S.A.')
app.mount('/static',StaticFiles(directory='static'),name='static')
class Input(BaseModel): data:dict=Field(default_factory=dict); actor:str='Administrador'
def stamp(x): return x.isoformat() if x else None
def audit(db,actor,action,module,rid=None,detail=''): db.add(Audit(actor=actor or 'Administrador',action=action,module=module,record_id=rid,detail=detail))
def serial(r): return {'id':r.id,'data':r.data,'created_at':stamp(r.created_at),'updated_at':stamp(r.updated_at)}
@app.get('/',response_class=HTMLResponse)
def home(): return FileResponse('static/index.html')
@app.get('/api/records/{module}')
def records(module:str):
 if module not in MODULES: raise HTTPException(404,'Módulo no encontrado')
 with Session() as db: return [serial(r) for r in db.query(Record).filter_by(module=module).order_by(Record.id.desc()).all()]
@app.post('/api/records/{module}')
def create(module:str,b:Input):
 if module not in MODULES: raise HTTPException(404,'Módulo no encontrado')
 with Session() as db:
  r=Record(module=module,data=b.data); db.add(r); db.flush(); audit(db,b.actor,'INGRESO',module,r.id,json.dumps(b.data,ensure_ascii=False)); db.commit(); db.refresh(r); return serial(r)
@app.put('/api/records/{module}/{rid}')
def update(module:str,rid:int,b:Input):
 if module not in MODULES: raise HTTPException(404,'Módulo no encontrado')
 with Session() as db:
  r=db.query(Record).filter_by(module=module,id=rid).first()
  if not r: raise HTTPException(404,'Registro no encontrado')
  old=r.data; r.data=b.data; audit(db,b.actor,'MODIFICACIÓN',module,rid,'Anterior: '+json.dumps(old,ensure_ascii=False)+' | Nuevo: '+json.dumps(b.data,ensure_ascii=False)); db.commit(); return serial(r)
@app.delete('/api/records/{module}/{rid}')
def delete(module:str,rid:int,request:Request):
 if module not in MODULES or module=='usuarios': raise HTTPException(403,'No se permite eliminar este registro')
 actor=request.query_params.get('actor','Administrador')
 with Session() as db:
  r=db.query(Record).filter_by(module=module,id=rid).first()
  if not r: raise HTTPException(404,'Registro no encontrado')
  detail=json.dumps(r.data,ensure_ascii=False); db.delete(r); audit(db,actor,'ELIMINACIÓN',module,rid,detail); db.commit(); return {'ok':True}
@app.get('/api/summary')
def summary():
 with Session() as db:
  counts={m:db.query(Record).filter_by(module=m).count() for m in MODULES}
  return {'counts':counts,'total_propietarios':counts['propietarios'],'total_unidades':counts['unidades']}
@app.get('/api/audit')
def audit_list():
 with Session() as db:
  return [{'id':a.id,'actor':a.actor,'action':a.action,'module':a.module,'record_id':a.record_id,'detail':a.detail,'created_at':stamp(a.created_at)} for a in db.query(Audit).order_by(Audit.id.desc()).limit(1000).all()]
@app.post('/api/reset')
def reset(b:Input):
 if b.data.get('confirmacion')!='RESTABLECER TODO': raise HTTPException(400,'Confirmación incorrecta')
 with Session() as db:
  # Keep only the primary administrator account, if present.
  users=db.query(Record).filter_by(module='usuarios').all()
  for u in users:
   if not u.data.get('principal'): db.delete(u)
  for m in ['propietarios','unidades','liquidaciones','pagos','descuentos']:
   db.query(Record).filter_by(module=m).delete(synchronize_session=False)
  audit(db,b.actor,'RESTABLECIMIENTO GENERAL','sistema',None,'Se eliminaron los datos operativos; se conservó el usuario principal y la auditoría.')
  db.commit()
 return {'ok':True,'message':'Datos operativos eliminados. Se conservó el administrador principal y la auditoría.'}
@app.get('/api/export')
def export():
 wb=Workbook(); wb.remove(wb.active)
 schemas={
  'propietarios':['nombres','cedula','telefono','correo'],
  'unidades':['propietario','placa','conductor','telefono','licencia'],
  'liquidaciones':['propietario','placas','periodo','base','porcentaje','comision','total','fecha','estado'],
  'pagos':['propietario','placas','fecha','forma','valor','numero_cheque','banco','estado','motivo'],
  'descuentos':['propietario','tipo','placa','descripcion','valor_total','cuotas','valor_cuota','cuota_actual','fecha','estado'],
  'usuarios':['usuario','rol','permisos']}
 labels={'nombres':'Nombres','cedula':'Cédula','telefono':'Teléfono','correo':'Correo','propietario':'Propietario','placa':'Placa','conductor':'Conductor','licencia':'Tipo de licencia','placas':'Placas','periodo':'Periodicidad','base':'Valor base','porcentaje':'Comisión (%)','comision':'Valor comisión','total':'Total liquidación','fecha':'Fecha','estado':'Estado','forma':'Forma de pago','valor':'Valor','numero_cheque':'Número de cheque','banco':'Banco','motivo':'Motivo de rechazo','tipo':'Tipo de descuento','descripcion':'Descripción','valor_total':'Valor total','cuotas':'Número de cuotas','valor_cuota':'Valor por cuota','cuota_actual':'Cuota','usuario':'Usuario','rol':'Rol','permisos':'Permisos'}
 with Session() as db:
  for m in MODULES:
   ws=wb.create_sheet(m.capitalize())
   keys=schemas[m]
   ws.append(['ID']+[labels[k] for k in keys]+['Fecha de ingreso','Última modificación'])
   for r in db.query(Record).filter_by(module=m).order_by(Record.id).all():
    d=r.data or {}; ws.append([r.id]+[d.get(k,'') for k in keys]+[stamp(r.created_at),stamp(r.updated_at)])
  ws=wb.create_sheet('Auditoría')
  ws.append(['ID','Usuario','Acción','Módulo','Registro','Detalle','Fecha y hora'])
  for a in db.query(Audit).order_by(Audit.id).all(): ws.append([a.id,a.actor,a.action,a.module,a.record_id,a.detail,stamp(a.created_at)])
 for ws in wb.worksheets:
  ws.freeze_panes='A2'; ws.auto_filter.ref=ws.dimensions
  for cell in ws[1]: cell.font=__import__('openpyxl').styles.Font(bold=True,color='FFFFFF'); cell.fill=__import__('openpyxl').styles.PatternFill('solid',fgColor='18334D')
  for col in ws.columns:
   letter=col[0].column_letter; ws.column_dimensions[letter].width=min(max(max(len(str(c.value or '')) for c in col)+2,14),42)
 out=io.BytesIO(); wb.save(out); out.seek(0)
 return StreamingResponse(out,media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',headers={'Content-Disposition':'attachment; filename=MOVILIZAPRO_datos.xlsx'})
