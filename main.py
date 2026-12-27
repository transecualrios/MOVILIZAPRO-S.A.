import os, json, io, hmac, hashlib, secrets, base64, time
from datetime import datetime, timezone, timedelta, date
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, StreamingResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, Column, Integer, String, DateTime, JSON, Text
from sqlalchemy.orm import declarative_base, sessionmaker
from sqlalchemy import func
from openpyxl import Workbook

DB=os.getenv('DATABASE_URL','sqlite:///./movilizapro.db')
# Render PostgreSQL: use psycopg v3 (installed in requirements.txt), not psycopg2.
if DB.startswith('postgres://'):
    DB=DB.replace('postgres://','postgresql+psycopg://',1)
elif DB.startswith('postgresql://'):
    DB=DB.replace('postgresql://','postgresql+psycopg://',1)
if DB.startswith('postgresql+psycopg://') and 'sslmode' not in DB:
    DB += ('&' if '?' in DB else '?')+'sslmode=require'
engine=create_engine(DB,connect_args={'check_same_thread':False} if DB.startswith('sqlite') else {},pool_pre_ping=True)
Session=sessionmaker(bind=engine,autoflush=False,autocommit=False)
Base=declarative_base()
MODULES=['propietarios','unidades','liquidaciones','pagos','descuentos','usuarios']

# Serialización y auditoría compartidas por todos los módulos.
def serial(record):
 return {
  'id':record.id,
  'module':record.module,
  'data':record.data or {},
  'created_at':stamp(record.created_at),
  'updated_at':stamp(record.updated_at)
 }

def audit(db, actor, action, module, record_id=None, detail=''):
 db.add(Audit(
  actor=actor or 'Administrador',
  action=action,
  module=module,
  record_id=record_id,
  detail=detail or ''
 ))
class Record(Base):
 __tablename__='records'; id=Column(Integer,primary_key=True); module=Column(String(40),index=True,nullable=False); data=Column(JSON,nullable=False,default=dict); created_at=Column(DateTime,default=lambda:datetime.now(timezone.utc)); updated_at=Column(DateTime,default=lambda:datetime.now(timezone.utc),onupdate=lambda:datetime.now(timezone.utc))
class Audit(Base):
 __tablename__='audit'; id=Column(Integer,primary_key=True); actor=Column(String(120),default='Administrador'); action=Column(String(80),nullable=False); module=Column(String(40),nullable=False); record_id=Column(Integer); detail=Column(Text,default=''); created_at=Column(DateTime,default=lambda:datetime.now(timezone.utc))
class AuthUser(Base):
 __tablename__='auth_users'; id=Column(Integer,primary_key=True); username=Column(String(80),unique=True,nullable=False,index=True); password_hash=Column(String(256),nullable=False); created_at=Column(DateTime,default=lambda:datetime.now(timezone.utc))
class AppSetting(Base):
 __tablename__='app_settings'; key=Column(String(80),primary_key=True); value=Column(Text,nullable=False)
Base.metadata.create_all(engine)
# La clave de sesión se conserva en PostgreSQL/SQLite y no cambia entre reinicios.
with Session() as _auth_db:
 if not _auth_db.query(AppSetting).filter_by(key='session_secret').first():
  _auth_db.add(AppSetting(key='session_secret',value=secrets.token_hex(32)))
  _auth_db.commit()
# Cuenta principal visible en el módulo Usuarios; los demás módulos comienzan vacíos.
with Session() as _db:
 _user_records=_db.query(Record).filter_by(module='usuarios').order_by(Record.id.asc()).all()
 _principal=next((x for x in _user_records if (x.data or {}).get('principal')),None)
 if not _principal:
  _principal=Record(module='usuarios',data={'usuario':'Administrador principal','rol':'Administrador','permisos':'Todos los módulos','principal':True})
  _db.add(_principal); _db.flush()
 _first_auth=_db.query(AuthUser).order_by(AuthUser.id.asc()).first()
 if _first_auth and not (_principal.data or {}).get('login_username'):
  _pd=dict(_principal.data or {}); _pd['login_username']=_first_auth.username; _principal.data=_pd
 _db.commit()
app=FastAPI(title='MOVILIZAPRO S.A.')
app.mount('/static',StaticFiles(directory='static'),name='static')
class Input(BaseModel): data:dict=Field(default_factory=dict); actor:str='Administrador'

SESSION_COOKIE='movilizapro_session'
SESSION_SECONDS=12*60*60

def _session_secret():
 with Session() as db:
  row=db.query(AppSetting).filter_by(key='session_secret').first()
  return (row.value if row else '').encode('utf-8')

def _make_token(username):
 payload=base64.urlsafe_b64encode(f'{username}|{int(time.time())+SESSION_SECONDS}'.encode()).decode().rstrip('=')
 sig=hmac.new(_session_secret(),payload.encode(),hashlib.sha256).hexdigest()
 return payload+'.'+sig

def _valid_user(request):
 token=request.cookies.get(SESSION_COOKIE,'')
 try:
  payload,sig=token.rsplit('.',1)
  expected=hmac.new(_session_secret(),payload.encode(),hashlib.sha256).hexdigest()
  if not hmac.compare_digest(sig,expected): return None
  raw=base64.urlsafe_b64decode(payload+'='*((4-len(payload)%4)%4)).decode()
  username,expires=raw.rsplit('|',1)
  if int(expires)<int(time.time()): return None
  with Session() as db:
   user=db.query(AuthUser).filter(func.lower(AuthUser.username)==username.lower()).first()
   return user.username if user else None
 except Exception:
  return None

@app.middleware('http')
async def require_login(request:Request, call_next):
 path=request.url.path
 protected=path.startswith('/api/') or path.startswith('/static/')
 if protected and not path.startswith('/api/auth/') and not _valid_user(request):
  return JSONResponse({'detail':'Sesión no iniciada. Ingrese con su usuario y contraseña.'},status_code=401)
 return await call_next(request)

class LoginInput(BaseModel): username:str; password:str

class RecoveryInput(BaseModel): recovery_key:str; username:str; password:str

@app.get('/recuperar-acceso',response_class=HTMLResponse)
def recovery_page():
 return FileResponse('static/recovery.html')

@app.post('/api/auth/recover')
def recover_admin(b:RecoveryInput):
 # Recovery is enabled only while the owner has explicitly configured a temporary
 # secret in Render's environment variables. The secret is single-use.
 expected=os.getenv('MOVILIZAPRO_RECOVERY_KEY','')
 if len(expected)<24 or not hmac.compare_digest(b.recovery_key,expected):
  raise HTTPException(403,'Clave temporal incorrecta o recuperación no habilitada.')
 username=b.username.strip().lower()
 if len(username)<3 or len(username)>80:
  raise HTTPException(400,'El usuario debe tener entre 3 y 80 caracteres.')
 if len(b.password)<10:
  raise HTTPException(400,'La contraseña debe tener al menos 10 caracteres.')
 used_key='recovery_used_'+hashlib.sha256(expected.encode('utf-8')).hexdigest()
 with Session() as db:
  if db.query(AppSetting).filter_by(key=used_key).first():
   raise HTTPException(403,'Esta clave temporal ya fue utilizada. Elimine la variable temporal de Render.')
  users=db.query(AuthUser).order_by(AuthUser.id.asc()).all()
  primary_rows=db.query(Record).filter_by(module='usuarios').order_by(Record.id.asc()).all()
  primary=next((r for r in primary_rows if (r.data or {}).get('principal')),None)
  if not primary:
   primary=Record(module='usuarios',data={'usuario':'Administrador principal','rol':'Administrador','permisos':'Todos los módulos','principal':True})
   db.add(primary); db.flush()
  if users:
   auth=users[0]
   duplicate=db.query(AuthUser).filter(func.lower(AuthUser.username)==username,AuthUser.id!=auth.id).first()
   if duplicate:
    raise HTTPException(409,'Ese usuario ya pertenece a otra cuenta. Elija otro nombre.')
   auth.username=username
   auth.password_hash=_password_hash(b.password)
  else:
   auth=AuthUser(username=username,password_hash=_password_hash(b.password))
   db.add(auth)
  pdata=dict(primary.data or {})
  pdata.update({'login_username':username,'rol':'Administrador','principal':True})
  primary.data=pdata
  db.add(AppSetting(key=used_key,value=datetime.now(timezone.utc).isoformat()))
  audit(db,username,'RECUPERACIÓN DE ACCESO','seguridad',primary.id,'Se restableció el acceso del administrador principal mediante clave temporal de un solo uso.')
  db.commit()
 response=JSONResponse({'ok':True,'message':'Acceso restablecido. Ya puede ingresar con las nuevas credenciales.'})
 response.set_cookie(SESSION_COOKIE,_make_token(username),httponly=True,secure=True,samesite='lax',max_age=SESSION_SECONDS,path='/')
 return response


def _password_hash(password, salt=None):
 salt=salt or secrets.token_hex(16)
 digest=hashlib.pbkdf2_hmac('sha256',password.encode('utf-8'),bytes.fromhex(salt),310000).hex()
 return f'pbkdf2_sha256$310000${salt}${digest}'

def _password_ok(password, encoded):
 try:
  scheme,iterations,salt,digest=encoded.split('$',3)
  if scheme!='pbkdf2_sha256': return False
  check=hashlib.pbkdf2_hmac('sha256',password.encode('utf-8'),bytes.fromhex(salt),int(iterations)).hex()
  return hmac.compare_digest(check,digest)
 except Exception: return False

@app.get('/auth/status')
def auth_status():
 with Session() as db: configured=db.query(AuthUser).count()>0
 return {'configured':configured}

@app.post('/api/auth/setup')
def auth_setup(b:LoginInput):
 username=b.username.strip().lower()
 if len(username)<3 or len(username)>80: raise HTTPException(400,'El usuario debe tener entre 3 y 80 caracteres.')
 if len(b.password)<10: raise HTTPException(400,'La contraseña debe tener al menos 10 caracteres.')
 with Session() as db:
  if db.query(AuthUser).count()>0: raise HTTPException(403,'La cuenta administradora ya fue creada. Inicie sesión.')
  db.add(AuthUser(username=username,password_hash=_password_hash(b.password)))
  principal=db.query(Record).filter_by(module='usuarios').all()
  primary=next((x for x in principal if (x.data or {}).get('principal')),None)
  if primary:
   pd=dict(primary.data or {}); pd['login_username']=username; primary.data=pd
  audit(db,username,'CONFIGURACIÓN DE ACCESO','seguridad',None,'Se creó la cuenta administradora inicial.')
  db.commit()
 response=JSONResponse({'ok':True,'username':username}, headers={'Cache-Control':'no-store'})
 response.set_cookie(SESSION_COOKIE,_make_token(username),httponly=True,secure=True,samesite='lax',max_age=SESSION_SECONDS,path='/')
 return response

@app.post('/api/auth/login')
def auth_login(b:LoginInput):
 with Session() as db:
  user=db.query(AuthUser).filter(func.lower(AuthUser.username)==b.username.strip().lower()).first()
  if not user or not _password_ok(b.password,user.password_hash): raise HTTPException(401,'Usuario o contraseña incorrectos.')
  username=user.username
 response=JSONResponse({'ok':True,'username':username}, headers={'Cache-Control':'no-store'})
 response.set_cookie(SESSION_COOKIE,_make_token(username),httponly=True,secure=True,samesite='lax',max_age=SESSION_SECONDS,path='/')
 return response

@app.post('/api/auth/logout')
def auth_logout():
 # Expirar explícitamente la cookie en la misma ruta y con los mismos atributos
 # usados al crearla para evitar que el navegador conserve una sesión anterior.
 response=JSONResponse({'ok':True},headers={'Cache-Control':'no-store, no-cache, must-revalidate','Pragma':'no-cache','Expires':'0'})
 response.set_cookie(SESSION_COOKIE,'',max_age=0,expires=0,path='/',secure=True,httponly=True,samesite='lax')
 return response

@app.get('/api/auth/me')
def auth_me(request:Request):
 username=_valid_user(request)
 if not username: raise HTTPException(401,'Sesión no iniciada.')
 with Session() as db:
  access=_user_access(request,db)
 return access

def _require_admin(request, db):
 username=_valid_user(request)
 if not username: raise HTTPException(401,'Sesión no iniciada.')
 account=db.query(Record).filter_by(module='usuarios').all()
 is_admin=any((r.data or {}).get('login_username','').lower()==username.lower() and (r.data or {}).get('rol')=='Administrador' for r in account)
 if not is_admin: raise HTTPException(403,'Solo un administrador puede administrar cuentas y contraseñas.')
 return username

def _owner_access_enabled(db):
 row=db.query(AppSetting).filter_by(key='external_owner_access').first()
 return (row.value if row else '0') == '1'

def _owner_for_account(db, account):
 try: owner_id=int(account.get('propietario_id') or 0)
 except (TypeError,ValueError): owner_id=0
 return db.query(Record).filter_by(module='propietarios',id=owner_id).first() if owner_id else None

def _owner_matches(db, record, owner):
 if not record or not owner: return False
 if record.module=='propietarios': return record.id==owner.id
 data=record.data or {}
 if str(data.get('propietario_id') or ''):
  return str(data.get('propietario_id'))==str(owner.id)
 # Historical rows without an ID are visible externally only when the name
 # identifies exactly one owner. Homonyms remain admin-only until reviewed.
 name=str(data.get('propietario') or '').strip()
 if not name: return False
 matches=[r for r in db.query(Record).filter_by(module='propietarios').all()
          if str((r.data or {}).get('nombres') or '').strip()==name]
 return len(matches)==1 and matches[0].id==owner.id

def _attach_owner_id(db, data):
 """Link new/edited operational rows by a unique owner name; never guess homonyms."""
 raw=data.get('propietario_id')
 if raw:
  try: owner=db.query(Record).filter_by(module='propietarios',id=int(raw)).first()
  except (TypeError,ValueError): owner=None
  if not owner: raise HTTPException(400,'La ficha de propietario vinculada no existe.')
  data['propietario_id']=owner.id
  data['propietario']=str((owner.data or {}).get('nombres') or data.get('propietario') or '')
  return data
 name=str(data.get('propietario') or '').strip()
 if name:
  matches=[r for r in db.query(Record).filter_by(module='propietarios').all()
           if str((r.data or {}).get('nombres') or '').strip()==name]
  if len(matches)>1:
   raise HTTPException(400,'Hay propietarios con el mismo nombre. Seleccione la ficha exacta para vincular este movimiento.')
  if len(matches)==1: data['propietario_id']=matches[0].id
 return data

def _user_access(request, db):
 username=_valid_user(request)
 if not username: raise HTTPException(401,'Sesión no iniciada.')
 records=db.query(Record).filter_by(module='usuarios').all()
 account=next((r.data or {} for r in records if str((r.data or {}).get('login_username') or '').lower()==username.lower()),{})
 role=str(account.get('rol') or 'Consulta')
 if role=='Propietario':
  if not _owner_access_enabled(db): raise HTTPException(403,'El acceso externo de propietarios está desactivado por el administrador.')
  owner=_owner_for_account(db,account)
  if not owner: raise HTTPException(403,'Esta cuenta no tiene una ficha de propietario vinculada. Contacte al administrador.')
  return {'username':username,'rol':'Propietario','permisos':['ficha'],'propietario_id':owner.id,'propietario_nombre':str((owner.data or {}).get('nombres') or '')}
 raw=account.get('permisos',[])
 if role=='Administrador' or (isinstance(raw,str) and 'todos' in raw.lower()):
  allowed=list(dict.fromkeys(['resumen','propietarios','unidades','liquidaciones','pagos','descuentos','ficha','usuarios','auditoria']))
 elif isinstance(raw,list):
  allowed=[str(x) for x in raw]
 elif isinstance(raw,str):
  allowed=[x.strip() for x in raw.split(',') if x.strip()]
 else:
  allowed=[]
 return {'username':username,'rol':role,'permisos':allowed}

def _validate_user_permissions(data):
 role=str(data.get('rol') or 'Consulta')
 if role not in ('Administrador','Operario','Consulta','Propietario'):
  raise HTTPException(400,'Seleccione un rol válido: Administrador, Operario, Consulta o Propietario.')
 if role=='Propietario':
  if not data.get('propietario_id'): raise HTTPException(400,'Seleccione la ficha del propietario vinculada a esta cuenta.')
  data['permisos']=['ficha']
  return data
 allowed={'resumen','propietarios','unidades','liquidaciones','pagos','descuentos','ficha','auditoria'}
 raw=data.get('permisos',[])
 if role=='Administrador':
  data['permisos']=['resumen','propietarios','unidades','liquidaciones','pagos','descuentos','ficha','usuarios','auditoria']
 else:
  if not isinstance(raw,list): raw=[]
  selected=list(dict.fromkeys(str(x) for x in raw if str(x) in allowed))
  if not selected: raise HTTPException(400,'Seleccione al menos un módulo para este usuario.')
  data['permisos']=selected
 return data

def _require_module_access(request, db, module, write=False):
 access=_user_access(request,db)
 if module=='usuarios':
  if access['rol']!='Administrador': raise HTTPException(403,'Solo un administrador puede administrar usuarios.')
  return access
 if access['rol']!='Administrador' and module not in access['permisos'] and not (not write and 'ficha' in access['permisos'] and module in ('propietarios','unidades','liquidaciones','pagos','descuentos')):
  raise HTTPException(403,'No tiene permiso para ingresar a este módulo.')
 if write and access['rol']=='Consulta':
  raise HTTPException(403,'Su rol Consulta permite ver información, pero no modificarla.')
 return access

class PasswordResetInput(BaseModel): password:str

@app.post('/api/users/{rid}/reset-password')
def reset_user_password(rid:int,b:PasswordResetInput,request:Request):
 if len(b.password)<10: raise HTTPException(400,'La contraseña debe tener al menos 10 caracteres.')
 with Session() as db:
  actor=_require_admin(request,db)
  record=db.query(Record).filter_by(module='usuarios',id=rid).first()
  if not record: raise HTTPException(404,'Usuario no encontrado.')
  username=(record.data or {}).get('login_username')
  if not username: raise HTTPException(400,'Este registro todavía no tiene una cuenta de acceso. Edítelo y asígnele usuario y contraseña.')
  user=db.query(AuthUser).filter(func.lower(AuthUser.username)==username.lower()).first()
  if not user: raise HTTPException(404,'No se encontró la cuenta de acceso asociada.')
  user.password_hash=_password_hash(b.password)
  audit(db,actor,'RESTABLECIMIENTO DE CONTRASEÑA','usuarios',rid,'Se restableció la contraseña de '+username)
  db.commit()
 return {'ok':True,'message':'Contraseña restablecida correctamente.'}
def stamp(x): return x.isoformat() if x else None

def money(v):
 try: return round(max(0.0, float(v or 0)), 2)
 except (TypeError, ValueError): return 0.0

def split_plates(value):
 if isinstance(value, list): return [str(x).strip() for x in value if str(x).strip()]
 return [x.strip() for x in str(value or '').split(',') if x.strip()]

def liquidation_net(d):
 # Prefer an explicit net value; migrate legacy records using base minus commission.
 if 'neto' in d: return money(d.get('neto'))
 if 'base' in d:
  base=money(d.get('base')); rate=float(d.get('porcentaje', 12) or 0)
  return money(base-base*rate/100)
 return money(d.get('total'))

def recalculate_payments(db, owner, owner_id=None):
 """Rebuild allocations for one owner identity; legacy name-only rows are included only for unique names."""
 owner_name=str(owner or '').strip()
 matching_owners=[r for r in db.query(Record).filter_by(module='propietarios').all()
                  if str((r.data or {}).get('nombres') or '').strip()==owner_name] if owner_name else []
 if owner_id is None and len(matching_owners)==1: owner_id=matching_owners[0].id
 legacy_name_is_unique=len(matching_owners)==1
 def belongs(record):
  data=record.data or {}
  if owner_id is not None:
   if str(data.get('propietario_id') or '')==str(owner_id): return True
   return bool(not data.get('propietario_id') and legacy_name_is_unique and
               str(data.get('propietario') or '').strip()==owner_name)
  return bool(owner_name and not data.get('propietario_id') and
              str(data.get('propietario') or '').strip()==owner_name and legacy_name_is_unique)
 liquidations=db.query(Record).filter_by(module='liquidaciones').order_by(Record.id.asc()).all()
 liquidations=[r for r in liquidations if belongs(r)]
 payments=db.query(Record).filter_by(module='pagos').order_by(Record.id.asc()).all()
 payments=[r for r in payments if belongs(r)]
 discounts=db.query(Record).filter_by(module='descuentos').order_by(Record.id.asc()).all()
 discounts=[r for r in discounts if belongs(r) and (r.data or {}).get('estado')=='Aprobado']
 paid_by_id={r.id:0.0 for r in liquidations}
 discount_by_id={r.id:0.0 for r in liquidations}
 def candidates_for(wanted):
  result=[]
  for liq in liquidations:
   lplates=set(split_plates((liq.data or {}).get('placas')))
   if wanted and lplates and not (wanted & lplates): continue
   if wanted and not lplates: continue
   result.append(liq)
  return result
 for payment in payments:
  d=dict(payment.data or {}); d['aplicaciones']=[]
  amount=money(d.get('valor')) if d.get('estado') not in ('Rechazado','Anulado') else 0.0
  for liq in candidates_for(set(split_plates(d.get('placas')))):
   due=max(0.0,liquidation_net(liq.data or {})-paid_by_id[liq.id]-discount_by_id[liq.id])
   applied=money(min(amount,due))
   if applied>0:
    paid_by_id[liq.id]=money(paid_by_id[liq.id]+applied); amount=money(amount-applied)
    d['aplicaciones'].append({'liquidacion_id':liq.id,'valor':applied})
   if amount<=0: break
  d['valor_sin_asignar']=money(amount); payment.data=d
 for discount in discounts:
  d=dict(discount.data or {}); d['aplicaciones_descuento']=[]
  installment=money(d.get('valor_cuota') or d.get('valor_total'))
  installments=max(0,int(d.get('cuotas_aplicadas',0) or 0))
  amount=money(min(money(d.get('valor_total')),installment*installments))
  wanted=set(split_plates(d.get('placa')))
  for liq in candidates_for(wanted):
   due=max(0.0,liquidation_net(liq.data or {})-paid_by_id[liq.id]-discount_by_id[liq.id])
   applied=money(min(amount,due))
   if applied>0:
    discount_by_id[liq.id]=money(discount_by_id[liq.id]+applied); amount=money(amount-applied)
    d['aplicaciones_descuento'].append({'liquidacion_id':liq.id,'valor':applied})
   if amount<=0: break
  d['valor_sin_asignar']=money(amount); d['aplicado']=money(sum(x['valor'] for x in d['aplicaciones_descuento'])); discount.data=d
 for liq in liquidations:
  d=dict(liq.data or {}); total=liquidation_net(d); paid=money(paid_by_id[liq.id]); discounted=money(discount_by_id[liq.id])
  balance=money(max(0,total-paid-discounted))
  d.update({'base':money(d.get('base')),'comision':money(d.get('comision', money(d.get('base'))*float(d.get('porcentaje',12) or 0)/100)),
            'neto':total,'total':total,'pagado':paid,'descuentos_aplicados':discounted,'saldo':balance,
            'estado':'Pagado' if balance<=0 else ('Pago parcial' if paid+discounted>0 else 'Pendiente')})
  liq.data=d
# Financial balances are intentionally not recalculated at startup/deploy.
# Recalculations run only after an explicit payment/liquidation/discount operation.

@app.get('/',response_class=HTMLResponse)
def home(request:Request):
 headers={'Cache-Control':'no-store, no-cache, must-revalidate','Pragma':'no-cache','Expires':'0'}
 if not _valid_user(request):
  return FileResponse('static/login.html',headers=headers)
 path='static/index.html'
 if not os.path.exists(path): path='static/MOVILIZAPRO_index_corregido.html'
 return FileResponse(path,headers=headers)
@app.get('/api/records/{module}')
def records(module:str,request:Request):
 if module not in MODULES: raise HTTPException(404,'Módulo no encontrado')
 with Session() as db:
  access=_require_module_access(request,db,module,False)
  if access['rol']=='Propietario' and module not in ('propietarios','unidades','liquidaciones','pagos','descuentos'):
   raise HTTPException(403,'Su cuenta solo puede consultar su ficha de propietario.')
  rows=db.query(Record).filter_by(module=module).order_by(Record.id.desc()).all()
  if access['rol']=='Propietario':
   owner=db.query(Record).filter_by(module='propietarios',id=access['propietario_id']).first()
   rows=[x for x in rows if _owner_matches(db,x,owner)]
  return [serial(x) for x in rows]
def validate_liquidation_data(data):
 start=str(data.get('fecha_desde') or data.get('fecha') or '').strip()
 end=str(data.get('fecha_hasta') or data.get('fecha') or '').strip()
 if not start or not end:
  raise HTTPException(400,'Ingrese la fecha desde y la fecha hasta de la liquidación.')
 try:
  start_date=date.fromisoformat(start[:10]); end_date=date.fromisoformat(end[:10])
 except ValueError:
  raise HTTPException(400,'Las fechas de liquidación no tienen un formato válido.')
 if start_date>end_date:
  raise HTTPException(400,'La fecha desde no puede ser posterior a la fecha hasta.')
 data['fecha_desde']=start_date.isoformat(); data['fecha_hasta']=end_date.isoformat(); data['fecha']=start_date.isoformat()
 encoded=data.get('respaldo_base64')
 if encoded:
  name=os.path.basename(str(data.get('respaldo_nombre') or '')).lower()
  allowed=('.xlsx','.xls','.csv','.jpg','.jpeg','.png','.webp','.gif')
  if not name.endswith(allowed):
   raise HTTPException(400,'El respaldo debe ser un Excel, CSV o una fotografía.')
  if not isinstance(encoded,str) or not encoded.startswith('data:') or len(encoded)>12*1024*1024:
   raise HTTPException(400,'El respaldo no es válido o supera el límite de 8 MB.')
 return data

@app.get('/api/liquidations/{rid}/backup')
def liquidation_backup(rid:int,request:Request):
 with Session() as db:
  access=_require_module_access(request,db,'liquidaciones',False)
  record=db.query(Record).filter_by(module='liquidaciones',id=rid).first()
  if not record: raise HTTPException(404,'Liquidación no encontrada.')
  if access['rol']=='Propietario':
   owner=db.query(Record).filter_by(module='propietarios',id=access['propietario_id']).first()
   if not _owner_matches(db,record,owner): raise HTTPException(404,'Liquidación no encontrada.')
  data=record.data or {}; encoded=data.get('respaldo_base64')
  if not encoded or ',' not in encoded: raise HTTPException(404,'Esta liquidación no tiene respaldo adjunto.')
  try: raw=base64.b64decode(encoded.split(',',1)[1],validate=True)
  except Exception: raise HTTPException(500,'No se pudo leer el respaldo guardado.')
  name=os.path.basename(str(data.get('respaldo_nombre') or 'respaldo'))
  media=str(data.get('respaldo_tipo') or 'application/octet-stream')
  disposition='inline' if media.startswith('image/') else 'attachment'
  return StreamingResponse(io.BytesIO(raw),media_type=media,headers={'Content-Disposition':disposition+'; filename="'+name.replace('"','')+'"'})

@app.post('/api/records/{module}')
def create(module:str,b:Input,request:Request):
 if module not in MODULES: raise HTTPException(404,'Módulo no encontrado')
 with Session() as db:
  if module!='usuarios': _require_module_access(request,db,module,True)
  data=dict(b.data or {})
  if module=='usuarios':
   actor=_require_admin(request,db)
   data=_validate_user_permissions(data)
   if data.get('rol')=='Propietario':
    if not _owner_access_enabled(db): raise HTTPException(403,'El acceso externo de propietarios está desactivado. Habilítelo primero en Usuarios.')
    owner=_owner_for_account(db,data)
    if not owner: raise HTTPException(400,'La ficha seleccionada no existe.')
    data['propietario_id']=owner.id
   else: data.pop('propietario_id',None)
   login_name=str(data.pop('login_username','') or '').strip().lower()
   password=str(data.pop('password','') or '')
   if len(login_name)<3 or len(login_name)>80: raise HTTPException(400,'El usuario de acceso debe tener entre 3 y 80 caracteres.')
   if len(password)<10: raise HTTPException(400,'La contraseña debe tener al menos 10 caracteres.')
   if db.query(AuthUser).filter(func.lower(AuthUser.username)==login_name).first(): raise HTTPException(409,'Ese nombre de usuario ya existe. Elija otro.')
   data['login_username']=login_name
   db.add(AuthUser(username=login_name,password_hash=_password_hash(password)))
  if module in ('unidades','liquidaciones','pagos','descuentos'):
   data=_attach_owner_id(db,data)
  if module in ('unidades','liquidaciones','pagos','descuentos'):
   data=_attach_owner_id(db,data)
  if module=='liquidaciones':
   data=validate_liquidation_data(data)
   base=money(data.get('base')); rate=8 if data.get('periodo')=='Mensual' else 12
   commission=money(base*rate/100); net=money(base-commission)
   data.update({'porcentaje':rate,'comision':commission,'neto':net,'total':net,'pagado':0,'saldo':net,'estado':'Pendiente'})
  if module=='descuentos':
   data['estado']='Pendiente de aprobación'; data['aprobado']=False; data['aplicado']=0
  if module=='pagos':
   data['estado']='Confirmado'; data['motivo']=''; data['aplicaciones']=[]
  r=Record(module=module,data=data); db.add(r); db.flush()
  if module=='pagos': recalculate_payments(db,data.get('propietario'),data.get('propietario_id'))
  elif module=='liquidaciones': recalculate_payments(db,data.get('propietario'),data.get('propietario_id'))
  audit(db,b.actor,'INGRESO',module,r.id,json.dumps(data,ensure_ascii=False)); db.commit(); db.refresh(r); return serial(r)

@app.put('/api/records/{module}/{rid}')
def update(module:str,rid:int,b:Input,request:Request):
 if module not in MODULES: raise HTTPException(404,'Módulo no encontrado')
 with Session() as db:
  if module!='usuarios': _require_module_access(request,db,module,True)
  r=db.query(Record).filter_by(module=module,id=rid).first()
  if not r: raise HTTPException(404,'Registro no encontrado')
  old=dict(r.data or {}); data=dict(b.data or {})
  if module=='usuarios':
   actor=_require_admin(request,db)
   data=_validate_user_permissions(data)
   if data.get('rol')=='Propietario':
    if not _owner_access_enabled(db): raise HTTPException(403,'El acceso externo de propietarios está desactivado. Habilítelo primero en Usuarios.')
    owner=_owner_for_account(db,data)
    if not owner: raise HTTPException(400,'La ficha seleccionada no existe.')
    data['propietario_id']=owner.id
   else: data.pop('propietario_id',None)
   login_name=str(data.pop('login_username',old.get('login_username','')) or '').strip().lower()
   password=str(data.pop('password','') or '')
   old_login=str(old.get('login_username','')).lower()
   if not login_name: login_name=old_login
   if old.get('principal') and data.get('rol')!='Administrador': raise HTTPException(400,'La cuenta principal debe conservar el rol Administrador.')
   if not old_login:
    if len(login_name)<3 or len(login_name)>80: raise HTTPException(400,'El usuario de acceso debe tener entre 3 y 80 caracteres.')
    if len(password)<10: raise HTTPException(400,'Para asignar el primer acceso se requiere una contraseña de al menos 10 caracteres.')
    if db.query(AuthUser).filter(func.lower(AuthUser.username)==login_name).first(): raise HTTPException(409,'Ese nombre de usuario ya existe. Elija otro.')
    auth=AuthUser(username=login_name,password_hash=_password_hash(password)); db.add(auth)
   else:
    if login_name!=old_login: raise HTTPException(400,'El nombre de acceso no se puede cambiar desde esta pantalla. Para cambiarlo debe crearse otra cuenta.')
    auth=db.query(AuthUser).filter(func.lower(AuthUser.username)==old_login).first()
    if not auth: raise HTTPException(404,'No existe una cuenta de acceso asociada a este usuario.')
    if password:
     if len(password)<10: raise HTTPException(400,'La contraseña debe tener al menos 10 caracteres.')
     auth.password_hash=_password_hash(password)
   data['login_username']=login_name
  if module=='liquidaciones':
   data=validate_liquidation_data(data)
   base=money(data.get('base')); rate=8 if data.get('periodo')=='Mensual' else 12
   commission=money(base*rate/100); net=money(base-commission)
   data.update({'porcentaje':rate,'comision':commission,'neto':net,'total':net})
  if module=='pagos':
   data['aplicaciones']=[]; data['valor_sin_asignar']=0
  if module=='descuentos':
   # Editing a discount never silently approves or applies it.
   data['estado']='Pendiente de aprobación'; data['aprobado']=False; data['aplicado']=0
  r.data=data
  if module in ('pagos','liquidaciones','descuentos'):
   recalculate_payments(db,old.get('propietario'),old.get('propietario_id'))
   if data.get('propietario')!=old.get('propietario') or data.get('propietario_id')!=old.get('propietario_id'): recalculate_payments(db,data.get('propietario'),data.get('propietario_id'))
  audit(db,b.actor,'MODIFICACIÓN',module,rid,'Anterior: '+json.dumps(old,ensure_ascii=False)+' | Nuevo: '+json.dumps(data,ensure_ascii=False))
  db.commit(); db.refresh(r); return serial(r)

@app.delete('/api/records/{module}/{rid}')
def delete(module:str,rid:int,request:Request):
 if module not in MODULES or module=='usuarios': raise HTTPException(403,'No se permite eliminar este registro')
 actor=request.query_params.get('actor','Administrador')
 with Session() as db:
  _require_module_access(request,db,module,True)
  r=db.query(Record).filter_by(module=module,id=rid).first()
  if not r: raise HTTPException(404,'Registro no encontrado')
  if module=='propietarios':
   linked_id=str(r.id)
   linked_name=str((r.data or {}).get('nombres') or '').strip()
   linked_modules=('unidades','liquidaciones','pagos','descuentos')
   linked=[]
   for mod in linked_modules:
    for item in db.query(Record).filter_by(module=mod).all():
     d=item.data or {}
     if str(d.get('propietario_id') or '')==linked_id or (not d.get('propietario_id') and str(d.get('propietario') or '').strip()==linked_name):
      linked.append(mod); break
   linked_accounts=[u for u in db.query(Record).filter_by(module='usuarios').all()
                    if str((u.data or {}).get('propietario_id') or '')==linked_id]
   if linked or linked_accounts:
    raise HTTPException(409,'No se puede eliminar este propietario porque tiene movimientos o una cuenta vinculada. Conserve la ficha para proteger el historial.')
  owner=(r.data or {}).get('propietario')
  detail=json.dumps(r.data,ensure_ascii=False); db.delete(r); db.flush()
  if module in ('pagos','liquidaciones','descuentos'): recalculate_payments(db,owner,(r.data or {}).get('propietario_id'))
  audit(db,actor,'ELIMINACIÓN',module,rid,detail); db.commit(); return {'ok':True}

@app.post('/api/discounts/{rid}/approve')
def approve_discount(rid:int,b:Input,request:Request):
 with Session() as db:
  _require_module_access(request,db,'descuentos',True)
  r=db.query(Record).filter_by(module='descuentos',id=rid).first()
  if not r: raise HTTPException(404,'Descuento no encontrado')
  d=dict(r.data or {})
  d=_attach_owner_id(db,d)
  if d.get('estado')=='Aprobado': raise HTTPException(400,'Este descuento ya fue aprobado')
  today=datetime.now(timezone.utc).date()
  try: first_date=date.fromisoformat(str(d.get('fecha') or today.isoformat())[:10])
  except ValueError: first_date=today
  frequency=d.get('frecuencia','Mensual')
  next_date=first_date+timedelta(days=7 if frequency=='Semanal' else 30)
  installments=max(1,int(d.get('cuotas') or 1))
  first_due=first_date<=today
  applied_count=1 if first_due else 0
  d.update({'estado':'Aprobado','aprobado':True,'aprobado_por':b.actor or 'Administrador',
            'fecha_aprobacion':datetime.now(timezone.utc).isoformat(),'cuotas_aplicadas':applied_count,
            'cuota_actual':str(applied_count)+'/'+str(installments),
            'proxima_fecha':(next_date if first_due else first_date).isoformat() if applied_count<installments else None})
  r.data=d
  recalculate_payments(db,d.get('propietario'),d.get('propietario_id'))
  audit(db,b.actor,'APROBACIÓN','descuentos',rid,json.dumps(d,ensure_ascii=False))
  db.commit(); db.refresh(r); return serial(r)

@app.post('/api/discounts/{rid}/apply-next')
def apply_next_discount_installment(rid:int,b:Input,request:Request):
 with Session() as db:
  _require_module_access(request,db,'descuentos',True)
  r=db.query(Record).filter_by(module='descuentos',id=rid).first()
  if not r: raise HTTPException(404,'Descuento no encontrado')
  d=dict(r.data or {})
  d=_attach_owner_id(db,d)
  if d.get('estado')!='Aprobado': raise HTTPException(400,'El descuento debe estar aprobado')
  total_installments=max(1,int(d.get('cuotas') or 1))
  applied_installments=int(d.get('cuotas_aplicadas',0) or 0)
  if applied_installments>=total_installments: raise HTTPException(400,'Todas las cuotas ya fueron aplicadas')
  due_date=d.get('proxima_fecha')
  today=datetime.now(timezone.utc).date()
  try: due=date.fromisoformat(str(due_date)[:10])
  except (TypeError,ValueError): due=today
  if due>today: raise HTTPException(400,'La próxima cuota todavía no tiene fecha de aplicación')
  applied_installments+=1
  frequency=d.get('frecuencia','Mensual')
  next_date=due+timedelta(days=7 if frequency=='Semanal' else 30)
  d['cuotas_aplicadas']=applied_installments
  d['cuota_actual']=str(applied_installments)+'/'+str(total_installments)
  d['proxima_fecha']=next_date.isoformat() if applied_installments<total_installments else None
  r.data=d
  recalculate_payments(db,d.get('propietario'),d.get('propietario_id'))
  audit(db,b.actor,'APLICACIÓN DE CUOTA','descuentos',rid,json.dumps(d,ensure_ascii=False))
  db.commit(); db.refresh(r); return serial(r)

@app.post('/api/discounts/{rid}/reject')
def reject_discount(rid:int,b:Input,request:Request):
 with Session() as db:
  _require_module_access(request,db,'descuentos',True)
  r=db.query(Record).filter_by(module='descuentos',id=rid).first()
  if not r: raise HTTPException(404,'Descuento no encontrado')
  d=dict(r.data or {})
  if d.get('estado')=='Aprobado': raise HTTPException(400,'No se puede rechazar un descuento ya aprobado')
  d.update({'estado':'Rechazado','aprobado':False,'aplicado':0})
  r.data=d; audit(db,b.actor,'RECHAZO','descuentos',rid,json.dumps(d,ensure_ascii=False))
  db.commit(); db.refresh(r); return serial(r)

@app.get('/api/admin/owner-access')
def get_owner_access(request:Request):
 with Session() as db:
  _require_admin(request,db)
  return {'enabled':_owner_access_enabled(db)}

@app.put('/api/admin/owner-access')
def set_owner_access(b:Input,request:Request):
 with Session() as db:
  actor=_require_admin(request,db)
  enabled=bool(b.data.get('enabled'))
  row=db.query(AppSetting).filter_by(key='external_owner_access').first()
  if row: row.value='1' if enabled else '0'
  else: db.add(AppSetting(key='external_owner_access',value='1' if enabled else '0'))
  audit(db,actor,'CAMBIO DE ACCESO EXTERNO','seguridad',None,'Acceso externo '+('habilitado' if enabled else 'deshabilitado')+'. Las cuentas y fichas se conservaron.')
  db.commit()
 return {'ok':True,'enabled':enabled,'message':'Acceso externo '+('habilitado.' if enabled else 'deshabilitado. Las cuentas y fichas se conservaron.')}

@app.get('/api/summary')
def summary(request:Request):
 with Session() as db:
  access=_user_access(request,db)
  if access['rol']=='Propietario': raise HTTPException(403,'El resumen general no está disponible para cuentas de propietario.')
  counts={m:db.query(Record).filter_by(module=m).count() for m in MODULES}
  return {'counts':counts,'total_propietarios':counts['propietarios'],'total_unidades':counts['unidades']}
@app.post('/api/audit/reset')
def reset_audit(b:Input,request:Request):
 if b.data.get('confirmacion')!='BORRAR HISTORIAL':
  raise HTTPException(400,'Confirmación incorrecta. Escriba BORRAR HISTORIAL.')
 with Session() as db:
  actor=_require_admin(request,db)
  # Se elimina únicamente el historial; se conserva un evento de trazabilidad
  # para dejar constancia de quién realizó la limpieza.
  db.query(Audit).delete(synchronize_session=False)
  audit(db,actor,'HISTORIAL RESTABLECIDO','auditoria',None,
        'Se limpió el historial de auditoría. Los datos operativos y usuarios se conservaron.')
  db.commit()
 return {'ok':True,'message':'Historial limpiado. Se conservó un nuevo registro de trazabilidad; los demás datos no fueron modificados.'}

@app.get('/api/audit')
def audit_list(request:Request):
 with Session() as db:
  access=_require_module_access(request,db,'auditoria',False)
  if access['rol']=='Propietario': raise HTTPException(403,'La auditoría no está disponible para cuentas de propietario.')
  return [{'id':a.id,'actor':a.actor,'action':a.action,'module':a.module,'record_id':a.record_id,'detail':a.detail,'created_at':stamp(a.created_at)} for a in db.query(Audit).order_by(Audit.id.desc()).limit(1000).all()]
@app.post('/api/reset')
def reset(b:Input,request:Request):
 if b.data.get('confirmacion')!='RESTABLECER TODO': raise HTTPException(400,'Confirmación incorrecta')
 with Session() as db:
  _require_admin(request,db)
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
def export(request:Request):
 with Session() as db:
  _require_admin(request,db)
 wb=Workbook(); wb.remove(wb.active)
 schemas={
  'propietarios':['nombres','cedula','telefono','correo'],
  'unidades':['propietario','placa','conductor','telefono','licencia'],
  'liquidaciones':['propietario','placas','periodo','base','porcentaje','comision','total','fecha_desde','fecha_hasta','respaldo_nombre','estado'],
  'pagos':['propietario','placas','fecha','forma','valor','numero_cheque','banco','estado','motivo'],
  'descuentos':['propietario','tipo','placa','descripcion','valor_total','cuotas','valor_cuota','cuota_actual','fecha','estado'],
  'usuarios':['usuario','rol','permisos']}
 labels={'nombres':'Nombres','cedula':'Cédula','telefono':'Teléfono','correo':'Correo','propietario':'Propietario','placa':'Placa','conductor':'Conductor','licencia':'Tipo de licencia','placas':'Placas','periodo':'Periodicidad','base':'Valor base','porcentaje':'Comisión (%)','comision':'Valor comisión','total':'Total liquidación','fecha':'Fecha','fecha_desde':'Fecha desde','fecha_hasta':'Fecha hasta','respaldo_nombre':'Archivo de respaldo','estado':'Estado','forma':'Forma de pago','valor':'Valor','numero_cheque':'Número de cheque','banco':'Banco','motivo':'Motivo de rechazo','tipo':'Tipo de descuento','descripcion':'Descripción','valor_total':'Valor total','cuotas':'Número de cuotas','valor_cuota':'Valor por cuota','cuota_actual':'Cuota','usuario':'Usuario','rol':'Rol','permisos':'Permisos'}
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
