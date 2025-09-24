import streamlit as st
import os, json, uuid, datetime
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import base64

DATA_FILE = "data.enc"

def derive_key(password: str, salt: bytes):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=200000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def encrypt_json(obj, password: str):
    salt = os.urandom(16)
    key = derive_key(password, salt)
    f = Fernet(key)
    data = json.dumps(obj, default=str).encode()
    token = f.encrypt(data)
    return salt + token

def decrypt_blob(blob: bytes, password: str):
    salt = blob[:16]
    token = blob[16:]
    key = derive_key(password, salt)
    f = Fernet(key)
    data = f.decrypt(token)
    return json.loads(data.decode())

def load_data(password):
    if not os.path.exists(DATA_FILE):
        return {"medications": [], "logs": []}
    with open(DATA_FILE, "rb") as fh:
        blob = fh.read()
    try:
        return decrypt_blob(blob, password)
    except Exception as e:
        st.error("No se pudo descifrar: contraseña incorrecta o archivo corrupto.")
        return None

def save_data(obj, password):
    blob = encrypt_json(obj, password)
    with open(DATA_FILE, "wb") as fh:
        fh.write(blob)

st.title("Recordatorio de Medicación — Prototipo")

# password / modo local
password = st.sidebar.text_input("Contraseña local (para cifrar datos)", type="password")
if not password:
    st.sidebar.warning("Ingresá una contraseña para cargar/guardar datos.")
    st.stop()

data = load_data(password)
if data is None:
    st.stop()

st.sidebar.header("Agregar medicamento")
with st.sidebar.form("add_med"):
    name = st.text_input("Nombre del medicamento")
    dose = st.text_input("Dosis (ej: 1 pastilla, 300 mg)")
    times = st.text_input("Horarios (ej: 08:00,20:00) — separar por comas")
    start = st.date_input("Fecha inicio", value=datetime.date.today())
    add = st.form_submit_button("Agregar")
    if add:
        med = {
            "id": str(uuid.uuid4()),
            "name": name,
            "dose": dose,
            "times": [t.strip() for t in times.split(",") if t.strip()],
            "start": start.isoformat()
        }
        data["medications"].append(med)
        save_data(data, password)
        st.experimental_rerun()

st.header("Medicamentos")
now = datetime.datetime.now()
for med in data["medications"]:
    st.subheader(f'{med["name"]} — {med["dose"]}')
    st.write("Horarios:", ", ".join(med["times"]))
    # calcular próximo horario del día
    upcoming = []
    for t in med["times"]:
        hh, mm = [int(x) for x in t.split(":")]
        candidate = datetime.datetime.combine(now.date(), datetime.time(hh, mm))
        if candidate < now:
            candidate += datetime.timedelta(days=1)
        upcoming.append(candidate)
    next_due = min(upcoming) if upcoming else None
    if next_due:
        st.write("Próximo: ", next_due.strftime("%Y-%m-%d %H:%M"))
    if st.button(f"Marcar tomado ahora — {med['name']}", key=med["id"]):
        data["logs"].append({"med_id": med["id"], "timestamp": now.isoformat()})
        save_data(data, password)
        st.success("Registrado")

st.header("Historial de tomas")
if data["logs"]:
    for log in sorted(data["logs"], key=lambda x:x["timestamp"], reverse=True)[:50]:
        ts = datetime.datetime.fromisoformat(log["timestamp"])
        medname = next((m["name"] for m in data["medications"] if m["id"]==log["med_id"]), "Desconocido")
        st.write(f"{ts.strftime('%Y-%m-%d %H:%M')} — {medname}")
else:
    st.write("No hay tomas registradas.")

st.header("Adherencia (estimada)")
# cálculo simple: días desde primer inicio * cantidad de tomas por día esperadas
total_expected = 0
for m in data["medications"]:
    start = datetime.date.fromisoformat(m.get("start", datetime.date.today().isoformat()))
    days = (now.date() - start).days + 1
    total_expected += days * max(1, len(m.get("times", [])))
taken = len(data["logs"])
adherence = (taken / total_expected * 100) if total_expected>0 else 0
st.metric("Adherencia estimada (%)", f"{adherence:.1f}")

st.download_button("Exportar historial (CSV)", data="\n".join([f'{log["timestamp"]},{log["med_id"]}' for log in data["logs"]]), file_name="historial_tomas.csv")

