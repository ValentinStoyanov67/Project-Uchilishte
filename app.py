"""EduSphere - платформа за учители (Streamlit + SQLAlchemy + OpenAI), един файл."""
import hashlib
import hmac
import os
import re
import secrets
from contextlib import contextmanager
from datetime import date, datetime

import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv
from sqlalchemy import (Column, Date, DateTime, Float, ForeignKey, Integer, String,
                        Text, UniqueConstraint, Boolean, create_engine, event, select)
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv()
st.set_page_config(page_title="EduSphere", page_icon="🎓", layout="wide")

# ----------------------------------------------------------------- Конфигурация
def cfg(key: str, default: str = "") -> str:
    """Чете настройка от Streamlit secrets, после от променлива на средата."""
    try:
        if key in st.secrets:
            return str(st.secrets[key])
    except Exception:
        pass
    return os.getenv(key, default)


GRADE_TYPES = ["Писмен изпит", "Устно изпитване", "Домашна работа", "Проект", "Участие в час", "Друго"]
ATT_STATUSES = ["Присъства", "Отсъства", "Закъснява", "Извинено"]

# ------------------------------------------------------------------- Модели
Base = declarative_base()


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(120), nullable=False)
    full_name = Column(String(120), nullable=False)
    password_hash = Column(String(300), nullable=False)
    role = Column(String(20), nullable=False, default="teacher")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Student(Base):
    __tablename__ = "students"
    __table_args__ = (UniqueConstraint("teacher_id", "student_number"),)
    id = Column(Integer, primary_key=True)
    teacher_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    student_number = Column(String(30), nullable=False)
    class_name = Column(String(30), nullable=False)
    parent_email = Column(String(120))
    is_active = Column(Boolean, default=True)  # деактивиране вместо изтриване
    created_at = Column(DateTime, default=datetime.utcnow)


class Grade(Base):
    __tablename__ = "grades"
    id = Column(Integer, primary_key=True)
    student_id = Column(Integer, ForeignKey("students.id"), nullable=False, index=True)
    teacher_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    subject = Column(String(80), nullable=False)
    value = Column(Float, nullable=False)
    grade_type = Column(String(40), nullable=False)
    description = Column(String(300))
    grade_date = Column(Date, default=date.today)


class Lesson(Base):
    __tablename__ = "lessons"
    id = Column(Integer, primary_key=True)
    teacher_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    subject = Column(String(80), nullable=False)
    class_name = Column(String(30), nullable=False)
    lesson_date = Column(Date, default=date.today)
    description = Column(String(400))
    content = Column(Text)  # Markdown


class Attendance(Base):
    __tablename__ = "attendance"
    __table_args__ = (UniqueConstraint("student_id", "att_date"),)
    id = Column(Integer, primary_key=True)
    student_id = Column(Integer, ForeignKey("students.id"), nullable=False)
    teacher_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    att_date = Column(Date, nullable=False)
    status = Column(String(20), nullable=False)


@st.cache_resource
def get_sessionmaker():
    """Създава връзката и таблиците. За PostgreSQL задай DATABASE_URL."""
    url = cfg("DATABASE_URL", "sqlite:///edusphere.db")
    args = {"check_same_thread": False} if url.startswith("sqlite") else {}
    engine = create_engine(url, connect_args=args)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _fk(conn, _):
            conn.execute("PRAGMA foreign_keys=ON")
    Base.metadata.create_all(engine)
    return sessionmaker(engine, expire_on_commit=False)


@contextmanager
def db():
    s = get_sessionmaker()()
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        s.close()


def df_from(s, stmt, cols):
    return pd.DataFrame(s.execute(stmt).all(), columns=cols)

# ------------------------------------------------------------ Автентикация
def hash_password(pw: str) -> str:
    salt = secrets.token_hex(16)
    h = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex()
    return f"{salt}${h}"


def verify_password(pw: str, stored: str) -> bool:
    salt, h = stored.split("$")
    cand = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), 200_000).hex()
    return hmac.compare_digest(cand, h)


def password_error(pw: str) -> str | None:
    if len(pw) < 8 or not re.search(r"\d", pw) or not re.search(r"[A-Za-zА-Яа-я]", pw):
        return "Паролата трябва да е поне 8 символа, с букви и цифри."
    return None


def login_page():
    st.title("🎓 EduSphere")
    st.caption("Платформа за учители: ученици, оценки, уроци и AI асистент")
    tab_in, tab_up = st.tabs(["Вход", "Регистрация"])
    with tab_in:
        with st.form("login"):
            u = st.text_input("Потребителско име")
            p = st.text_input("Парола", type="password")
            if st.form_submit_button("Вход", type="primary"):
                with db() as s:
                    user = s.scalar(select(User).where(User.username == u.strip().lower()))
                    ok = user and user.is_active and verify_password(p, user.password_hash)
                    if ok:
                        st.session_state.update(uid=user.id, uname=user.full_name, role=user.role)
                        st.rerun()
                    else:
                        st.error("Грешно потребителско име или парола.")
    with tab_up:
        with st.form("register"):
            name = st.text_input("Име и фамилия")
            email = st.text_input("Имейл")
            u = st.text_input("Потребителско име", key="ru")
            p = st.text_input("Парола", type="password", key="rp")
            if st.form_submit_button("Създай профил"):
                err = None
                if not (name.strip() and u.strip()) or not re.match(r"[^@]+@[^@]+\.[^@]+", email):
                    err = "Попълни име, потребителско име и валиден имейл."
                err = err or password_error(p)
                if err:
                    st.error(err)
                else:
                    with db() as s:
                        if s.scalar(select(User).where(User.username == u.strip().lower())):
                            st.error("Това потребителско име е заето.")
                        else:
                            # Ролята се задава САМО от сървъра - тук винаги е учител.
                            s.add(User(username=u.strip().lower(), email=email.strip(),
                                       full_name=name.strip(), password_hash=hash_password(p),
                                       role="teacher"))
                            st.success("Профилът е създаден. Влез от таба „Вход“.")

# --------------------------------------------------------------- Страници
def students_df(s, uid, active_only=True):
    stmt = select(Student.id, Student.full_name, Student.student_number,
                  Student.class_name, Student.parent_email, Student.is_active
                  ).where(Student.teacher_id == uid).order_by(Student.class_name, Student.full_name)
    if active_only:
        stmt = stmt.where(Student.is_active.is_(True))
    return df_from(s, stmt, ["id", "Име", "Номер", "Клас", "Имейл на родител", "Активен"])


def page_dashboard():
    uid = st.session_state.uid
    st.title("📊 Табло")
    with db() as s:
        sd = students_df(s, uid)
        gr = df_from(s, select(Grade.value, Grade.subject).where(Grade.teacher_id == uid), ["v", "subject"])
        att = df_from(s, select(Attendance.status).where(Attendance.teacher_id == uid), ["status"])
        n_lessons = len(s.scalars(select(Lesson.id).where(Lesson.teacher_id == uid)).all())
        recent = df_from(s, select(Student.full_name, Grade.subject, Grade.value, Grade.grade_date)
                         .join(Student, Student.id == Grade.student_id).where(Grade.teacher_id == uid)
                         .order_by(Grade.id.desc()).limit(8), ["Ученик", "Предмет", "Оценка", "Дата"])
    c = st.columns(4)
    c[0].metric("Ученици", len(sd))
    c[1].metric("Уроци", n_lessons)
    c[2].metric("Среден успех", f"{gr.v.mean():.2f}" if len(gr) else "—")
    c[3].metric("Присъствия", f"{att.status.isin(['Присъства', 'Закъснява']).mean() * 100:.0f}%" if len(att) else "—")
    if not len(sd):
        st.info("Още няма данни. Започни от „Ученици“ и добави първия си ученик.")
        return
    l, r = st.columns(2)
    with l:
        st.subheader("Последни оценки")
        st.dataframe(recent, hide_index=True, use_container_width=True)
    with r:
        st.subheader("Среден успех по предмет")
        if len(gr) >= 3:
            st.plotly_chart(px.bar(gr.groupby("subject").v.mean().reset_index(), x="subject", y="v",
                                   labels={"subject": "Предмет", "v": "Среден"}, range_y=[2, 6]),
                            use_container_width=True)
        else:
            st.caption("Недостатъчно оценки за графика (поне 3).")


def page_students():
    uid = st.session_state.uid
    st.title("👩‍🎓 Ученици")
    t1, t2, t3 = st.tabs(["Списък", "Добави ученик", "Импорт / Експорт CSV"])
    with t1:
        with db() as s:
            df = students_df(s, uid, active_only=False)
        if df.empty:
            st.info("Няма ученици. Добави от следващия таб.")
        else:
            a, b, c = st.columns([3, 2, 2])
            q = a.text_input("Търсене по име или номер")
            cls = b.selectbox("Клас", ["Всички"] + sorted(df["Клас"].unique()))
            only_active = c.checkbox("Само активни", value=True)
            view = df.copy()
            if q:
                view = view[view["Име"].str.contains(q, case=False) | view["Номер"].str.contains(q, case=False)]
            if cls != "Всички":
                view = view[view["Клас"] == cls]
            if only_active:
                view = view[view["Активен"]]
            st.dataframe(view.drop(columns="id"), hide_index=True, use_container_width=True)
            st.divider()
            st.subheader("Редакция / деактивиране")
            opts = {f"{r['Име']} ({r['Клас']}, №{r['Номер']})": int(r["id"]) for _, r in df.iterrows()}
            choice = st.selectbox("Ученик", list(opts))
            with db() as s:
                stu = s.scalar(select(Student).where(Student.id == opts[choice], Student.teacher_id == uid))
                with st.form("edit_student"):
                    nm = st.text_input("Име", stu.full_name)
                    cl = st.text_input("Клас", stu.class_name)
                    pe = st.text_input("Имейл на родител", stu.parent_email or "")
                    act = st.checkbox("Активен", stu.is_active)
                    if st.form_submit_button("Запази"):
                        if nm.strip() and cl.strip():
                            stu.full_name, stu.class_name = nm.strip(), cl.strip()
                            stu.parent_email, stu.is_active = pe.strip() or None, act
                            st.success("Запазено.")
                        else:
                            st.error("Името и класът са задължителни.")
    with t2:
        with st.form("add_student", clear_on_submit=True):
            nm = st.text_input("Име и фамилия")
            num = st.text_input("Номер в класа / ученически номер")
            cl = st.text_input("Клас (напр. 7А)")
            pe = st.text_input("Имейл на родител (по желание)")
            if st.form_submit_button("Добави", type="primary"):
                if not (nm.strip() and num.strip() and cl.strip()):
                    st.error("Име, номер и клас са задължителни.")
                else:
                    with db() as s:
                        dup = s.scalar(select(Student).where(Student.teacher_id == uid,
                                                             Student.student_number == num.strip()))
                        if dup:
                            st.error("Вече има ученик с този номер.")
                        else:
                            s.add(Student(teacher_id=uid, full_name=nm.strip(), student_number=num.strip(),
                                          class_name=cl.strip(), parent_email=pe.strip() or None))
                            st.success(f"Добавен: {nm}")
    with t3:
        with db() as s:
            exp = students_df(s, uid, active_only=False).drop(columns="id")
        st.download_button("⬇️ Експорт на ученици (CSV)", exp.to_csv(index=False).encode("utf-8-sig"),
                           "students.csv", "text/csv")
        st.caption("За импорт: CSV с колони `Име`, `Номер`, `Клас` (и по желание `Имейл на родител`).")
        up = st.file_uploader("Качи CSV", type="csv")
        if up and st.button("Импортирай"):
            try:
                data = pd.read_csv(up, dtype=str).fillna("")
                missing = {"Име", "Номер", "Клас"} - set(data.columns)
                if missing:
                    st.error(f"Липсващи колони: {', '.join(missing)}")
                else:
                    added = skipped = 0
                    with db() as s:
                        have = set(s.scalars(select(Student.student_number).where(Student.teacher_id == uid)))
                        for _, r in data.iterrows():
                            n = r["Номер"].strip()
                            if not (r["Име"].strip() and n and r["Клас"].strip()) or n in have:
                                skipped += 1
                                continue
                            have.add(n)
                            s.add(Student(teacher_id=uid, full_name=r["Име"].strip(), student_number=n,
                                          class_name=r["Клас"].strip(),
                                          parent_email=r.get("Имейл на родител", "").strip() or None))
                            added += 1
                    st.success(f"Добавени: {added}. Пропуснати (дубликати/непълни редове): {skipped}.")
            except Exception as e:
                st.error(f"Грешка при четене на файла: {e}")


def grades_df(s, uid):
    return df_from(s, select(Grade.id, Student.full_name, Student.class_name, Grade.subject, Grade.value,
                             Grade.grade_type, Grade.grade_date, Grade.description)
                   .join(Student, Student.id == Grade.student_id).where(Grade.teacher_id == uid)
                   .order_by(Grade.grade_date.desc(), Grade.id.desc()),
                   ["id", "Ученик", "Клас", "Предмет", "Оценка", "Вид", "Дата", "Описание"])


def page_grades():
    uid = st.session_state.uid
    st.title("📝 Оценки")
    t1, t2, t3 = st.tabs(["Дневник", "Добави оценка", "Анализ"])
    with db() as s:
        sd = students_df(s, uid)
        gd = grades_df(s, uid)
    with t2:
        if sd.empty:
            st.info("Първо добави ученици.")
        else:
            opts = {f"{r['Име']} ({r['Клас']})": int(r["id"]) for _, r in sd.iterrows()}
            with st.form("add_grade", clear_on_submit=True):
                who = st.selectbox("Ученик", list(opts))
                subj = st.text_input("Предмет")
                val = st.number_input("Оценка (2.00 – 6.00)", 2.0, 6.0, 5.0, 0.25, format="%.2f")
                typ = st.selectbox("Вид", GRADE_TYPES)
                d = st.date_input("Дата", date.today())
                desc = st.text_input("Описание")
                if st.form_submit_button("Запази оценка", type="primary"):
                    if not subj.strip():
                        st.error("Предметът е задължителен.")
                    else:
                        with db() as s:
                            s.add(Grade(student_id=opts[who], teacher_id=uid, subject=subj.strip(),
                                        value=round(float(val), 2), grade_type=typ, grade_date=d,
                                        description=desc.strip() or None))
                        st.success("Оценката е записана. Обнови таба „Дневник“.")
    with t1:
        if gd.empty:
            st.info("Още няма оценки.")
        else:
            a, b, c = st.columns(3)
            f_cls = a.selectbox("Клас", ["Всички"] + sorted(gd["Клас"].unique()))
            f_sub = b.selectbox("Предмет", ["Всички"] + sorted(gd["Предмет"].unique()))
            f_stu = c.selectbox("Ученик", ["Всички"] + sorted(gd["Ученик"].unique()))
            v = gd
            for col, f in (("Клас", f_cls), ("Предмет", f_sub), ("Ученик", f_stu)):
                if f != "Всички":
                    v = v[v[col] == f]
            st.dataframe(v.drop(columns="id"), hide_index=True, use_container_width=True)
            st.download_button("⬇️ Експорт (CSV)", v.drop(columns="id").to_csv(index=False).encode("utf-8-sig"),
                               "grades.csv", "text/csv")
            if len(v):
                st.subheader("Редакция / изтриване")
                lab = {f"#{r['id']} · {r['Ученик']} · {r['Предмет']} · {r['Оценка']:.2f}": int(r["id"])
                       for _, r in v.iterrows()}
                pick = st.selectbox("Оценка", list(lab))
                new_v = st.number_input("Нова стойност", 2.0, 6.0, 5.0, 0.25, format="%.2f")
                c1, c2 = st.columns(2)
                if c1.button("Промени оценката"):
                    with db() as s:
                        g = s.scalar(select(Grade).where(Grade.id == lab[pick], Grade.teacher_id == uid))
                        g.value = round(float(new_v), 2)
                    st.success("Променено.")
                    st.rerun()
                sure = c2.checkbox("Потвърждавам изтриването")
                if c2.button("Изтрий", disabled=not sure):
                    with db() as s:
                        g = s.scalar(select(Grade).where(Grade.id == lab[pick], Grade.teacher_id == uid))
                        s.delete(g)
                    st.rerun()
    with t3:
        if len(gd) < 5:
            st.info("Нужни са поне 5 оценки за смислен анализ.")
        else:
            m = st.columns(4)
            m[0].metric("Среден успех", f"{gd['Оценка'].mean():.2f}")
            m[1].metric("Най-висока", f"{gd['Оценка'].max():.2f}")
            m[2].metric("Най-ниска", f"{gd['Оценка'].min():.2f}")
            m[3].metric("Брой оценки", len(gd))
            l, r = st.columns(2)
            l.plotly_chart(px.histogram(gd, x="Оценка", nbins=9, title="Разпределение"), use_container_width=True)
            avg = gd.groupby("Ученик")["Оценка"].mean().reset_index().sort_values("Оценка")
            r.plotly_chart(px.bar(avg, x="Оценка", y="Ученик", orientation="h", title="Среден успех по ученик",
                                  range_x=[2, 6]), use_container_width=True)
            ts = gd.sort_values("Дата").groupby("Дата")["Оценка"].mean().reset_index()
            st.plotly_chart(px.line(ts, x="Дата", y="Оценка", markers=True, title="Успех във времето"),
                            use_container_width=True)
            st.plotly_chart(px.bar(gd.groupby("Предмет")["Оценка"].mean().reset_index(), x="Предмет", y="Оценка",
                                   title="Среден успех по предмет", range_y=[2, 6]), use_container_width=True)


def page_lessons():
    uid = st.session_state.uid
    st.title("📚 Уроци")
    t1, t2 = st.tabs(["Всички уроци", "Нов урок"])
    with t2:
        with st.form("add_lesson", clear_on_submit=True):
            title = st.text_input("Заглавие")
            a, b, c = st.columns(3)
            subj = a.text_input("Предмет")
            cls = b.text_input("Клас")
            d = c.date_input("Дата", date.today())
            desc = st.text_input("Кратко описание")
            content = st.text_area("Съдържание (Markdown: # заглавия, - списъци, [връзка](url))", height=250)
            if st.form_submit_button("Запази урока", type="primary"):
                if not (title.strip() and subj.strip() and cls.strip()):
                    st.error("Заглавие, предмет и клас са задължителни.")
                else:
                    with db() as s:
                        s.add(Lesson(teacher_id=uid, title=title.strip(), subject=subj.strip(),
                                     class_name=cls.strip(), lesson_date=d, description=desc.strip(),
                                     content=content))
                    st.success("Урокът е запазен.")
    with t1:
        q = st.text_input("Търсене")
        with db() as s:
            lessons = s.scalars(select(Lesson).where(Lesson.teacher_id == uid)
                                .order_by(Lesson.lesson_date.desc())).all()
            lessons = [l for l in lessons if q.lower() in f"{l.title} {l.subject} {l.class_name}".lower()]
            if not lessons:
                st.info("Няма намерени уроци.")
            for l in lessons:
                with st.expander(f"{l.lesson_date:%d.%m.%Y} · {l.title} · {l.subject} · {l.class_name}"):
                    st.caption(l.description or "")
                    st.markdown(l.content or "*Няма съдържание.*")
                    with st.form(f"edit_{l.id}"):
                        nt = st.text_input("Заглавие", l.title)
                        nc = st.text_area("Съдържание", l.content or "", height=200)
                        sure = st.checkbox("Потвърждавам изтриването")
                        c1, c2 = st.columns(2)
                        save = c1.form_submit_button("Запази промените")
                        dele = c2.form_submit_button("Изтрий урока")
                    if save and nt.strip():
                        l.title, l.content = nt.strip(), nc
                        s.commit()
                        st.rerun()
                    if dele:
                        if sure:
                            s.delete(l)
                            s.commit()
                            st.rerun()
                        else:
                            st.warning("Отбележи потвърждение, за да изтриеш.")


def page_attendance():
    uid = st.session_state.uid
    st.title("✅ Присъствия")
    with db() as s:
        sd = students_df(s, uid)
    if sd.empty:
        st.info("Първо добави ученици.")
        return
    a, b = st.columns(2)
    cls = a.selectbox("Клас", sorted(sd["Клас"].unique()))
    d = b.date_input("Дата", date.today())
    cl = sd[sd["Клас"] == cls]
    with db() as s:
        ex = {r.student_id: r.status for r in s.scalars(
            select(Attendance).where(Attendance.teacher_id == uid, Attendance.att_date == d))}
    table = pd.DataFrame({"id": cl["id"], "Ученик": cl["Име"],
                          "Статус": [ex.get(int(i), "Присъства") for i in cl["id"]]})
    edited = st.data_editor(table, hide_index=True, use_container_width=True, disabled=["id", "Ученик"],
                            column_config={"id": None, "Статус": st.column_config.SelectboxColumn(
                                "Статус", options=ATT_STATUSES, required=True)})
    if st.button("Запази присъствията", type="primary"):
        valid = set(int(i) for i in cl["id"])  # само ученици на този учител
        with db() as s:
            for _, r in edited.iterrows():
                sid = int(r["id"])
                if sid not in valid:
                    continue
                rec = s.scalar(select(Attendance).where(Attendance.student_id == sid, Attendance.att_date == d))
                if rec:
                    rec.status = r["Статус"]
                else:
                    s.add(Attendance(student_id=sid, teacher_id=uid, att_date=d, status=r["Статус"]))
        st.success("Запазено.")


def page_ai():
    st.title("🤖 AI асистент")
    key = cfg("OPENAI_API_KEY")
    if not key:
        st.warning("Липсва OPENAI_API_KEY. Добави го в `.env` (локално) или в Streamlit secrets.")
        return
    with st.expander("Контекст (по желание)"):
        c = st.columns(3)
        subj = c[0].text_input("Предмет")
        lvl = c[1].text_input("Клас / ниво")
        lang = c[2].text_input("Език на отговора", "български")
    system = ("You are EduSphere AI, an educational assistant for teachers. Provide accurate, age-appropriate, "
              "educationally useful answers: lesson plans, tests, explanations, examples, homework, activities. "
              "Do not invent student grades, attendance or school data. If uncertain, say so. "
              f"Reply in {lang}. Subject: {subj or 'not specified'}. Grade level: {lvl or 'not specified'}.")
    if "chat" not in st.session_state:
        st.session_state.chat = []
    if st.button("Нов разговор"):
        st.session_state.chat = []
        st.rerun()
    for m in st.session_state.chat:
        st.chat_message(m["role"]).write(m["content"])
    if prompt := st.chat_input("Напр.: Направи план на урок за дроби за 5. клас"):
        st.session_state.chat.append({"role": "user", "content": prompt})
        st.chat_message("user").write(prompt)
        try:
            from openai import OpenAI, AuthenticationError, RateLimitError
            client = OpenAI(api_key=key)
            stream = client.chat.completions.create(
                model=cfg("OPENAI_MODEL", "gpt-4o-mini"), stream=True,
                max_tokens=int(cfg("AI_MAX_TOKENS", "1500")),
                messages=[{"role": "system", "content": system}] + st.session_state.chat[-12:])

            def gen():
                for ch in stream:
                    if ch.choices and ch.choices[0].delta.content:
                        yield ch.choices[0].delta.content

            with st.chat_message("assistant"):
                text = st.write_stream(gen())
            st.session_state.chat.append({"role": "assistant", "content": text})
        except AuthenticationError:
            st.error("Невалиден API ключ.")
        except RateLimitError:
            st.error("Лимитът на заявките е достигнат. Опитай след малко.")
        except Exception as e:
            st.error(f"AI не е достъпен в момента: {e}")

# ------------------------------------------------------------------ Старт
def main():
    if "uid" not in st.session_state:
        login_page()
        return
    with st.sidebar:
        st.markdown(f"**{st.session_state.uname}**")
        if st.button("Изход"):
            st.session_state.clear()
            st.rerun()
    nav = st.navigation([
        st.Page(page_dashboard, title="Табло", icon="📊", default=True),
        st.Page(page_students, title="Ученици", icon="👩‍🎓"),
        st.Page(page_grades, title="Оценки", icon="📝"),
        st.Page(page_lessons, title="Уроци", icon="📚"),
        st.Page(page_attendance, title="Присъствия", icon="✅"),
        st.Page(page_ai, title="AI асистент", icon="🤖"),
    ])
    nav.run()


main()
