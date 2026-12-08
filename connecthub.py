"""
ConnectHub - Private LAN-based social network (single file, Streamlit)

Install:   pip install streamlit
Run:       streamlit run connecthub.py --server.address 0.0.0.0 --server.port 8501
Open:      http://<server-private-ip>:8501   (example: http://192.168.1.100:8501)

Optional environment variables:
  CONNECTHUB_SUBNETS   comma-separated allowed networks
                       (default: 127.0.0.1/32,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12)
  CONNECTHUB_STRICT    "1" = block clients whose IP cannot be detected
  CONNECTHUB_DB        path of the SQLite file (default: connecthub.db)

The first account registered becomes the admin.
Works fully offline. No external services are used.
"""

import hashlib
import hmac
import ipaddress
import os
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from functools import wraps
from typing import Iterator, List, Optional

import streamlit as st

# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
DB_PATH = os.environ.get("CONNECTHUB_DB", "connecthub.db")
ALLOWED_SUBNETS = [
    ipaddress.ip_network(s.strip())
    for s in os.environ.get(
        "CONNECTHUB_SUBNETS",
        "127.0.0.1/32,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12",
    ).split(",")
    if s.strip()
]
STRICT_IP = os.environ.get("CONNECTHUB_STRICT", "0") == "1"
MAX_POST_LEN = 1000
MAX_COMMENT_LEN = 300
MAX_MSG_LEN = 500
FEED_BATCH = 10
REFRESH_SECONDS = 4

st.set_page_config(page_title="ConnectHub", page_icon="🔗", layout="centered")


# --------------------------------------------------------------------------
# OOP models
# --------------------------------------------------------------------------
@dataclass
class User:
    id: int
    username: str
    role: str
    created_at: str

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


@dataclass
class Post:
    id: int
    user_id: int
    username: str
    content: str
    created_at: str
    updated_at: Optional[str]
    likes: int
    liked_by_me: bool
    comment_count: int


@dataclass
class Comment:
    id: int
    post_id: int
    username: str
    content: str
    created_at: str


@dataclass
class Message:
    id: int
    sender_id: int
    receiver_id: int
    content: str
    created_at: str


# --------------------------------------------------------------------------
# Database layer
# --------------------------------------------------------------------------
def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@st.cache_resource
def init_db() -> bool:
    with db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                pw_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'member',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS posts(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT
            );
            CREATE TABLE IF NOT EXISTS likes(
                post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                PRIMARY KEY(post_id, user_id)
            );
            CREATE TABLE IF NOT EXISTS comments(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS messages(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sender_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                receiver_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS notifications(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                text TEXT NOT NULL,
                created_at TEXT NOT NULL,
                is_read INTEGER NOT NULL DEFAULT 0
            );
            """
        )
    return True


# --------------------------------------------------------------------------
# Security helpers
# --------------------------------------------------------------------------
def hash_password(password: str, salt: Optional[str] = None):
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode(), bytes.fromhex(salt), 200_000
    ).hex()
    return digest, salt


def verify_password(password: str, pw_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate, pw_hash)


def client_ip() -> Optional[str]:
    """Best-effort detection of the browser's IP address."""
    ip = getattr(st.context, "ip_address", None)
    if ip:
        return ip
    try:
        fwd = st.context.headers.get("X-Forwarded-For")
        if fwd:
            return fwd.split(",")[0].strip()
    except Exception:
        pass
    return None


def ip_allowed() -> bool:
    ip = client_ip()
    if ip is None:
        return not STRICT_IP
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return True
    return any(addr in net for net in ALLOWED_SUBNETS)


# Decorators for authentication / access control
def login_required(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        if not ip_allowed():
            st.error("Access denied: your device is not on the approved LAN.")
            st.stop()
        if "user" not in st.session_state:
            st.warning("Please log in first.")
            st.stop()
        return func(*args, **kwargs)

    return wrapper


def admin_required(func):
    @wraps(func)
    @login_required
    def wrapper(*args, **kwargs):
        if not me().is_admin:
            st.error("Admins only.")
            st.stop()
        return func(*args, **kwargs)

    return wrapper


def me() -> User:
    return st.session_state["user"]


# --------------------------------------------------------------------------
# Data operations
# --------------------------------------------------------------------------
def register_user(username: str, password: str) -> str:
    username = username.strip()
    if not (3 <= len(username) <= 20) or not username.replace("_", "").isalnum():
        return "Username must be 3-20 letters/numbers/underscores."
    if len(password) < 6:
        return "Password must be at least 6 characters."
    pw_hash, salt = hash_password(password)
    with db() as c:
        first = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
        try:
            c.execute(
                "INSERT INTO users(username,pw_hash,salt,role,created_at) VALUES(?,?,?,?,?)",
                (username, pw_hash, salt, "admin" if first else "member", now()),
            )
        except sqlite3.IntegrityError:
            return "That username is already taken."
    return ""


def login_user(username: str, password: str) -> Optional[User]:
    with db() as c:
        row = c.execute(
            "SELECT * FROM users WHERE username = ?", (username.strip(),)
        ).fetchone()
    if row and verify_password(password, row["pw_hash"], row["salt"]):
        return User(row["id"], row["username"], row["role"], row["created_at"])
    return None


def notify(user_id: int, text: str) -> None:
    with db() as c:
        c.execute(
            "INSERT INTO notifications(user_id,text,created_at) VALUES(?,?,?)",
            (user_id, text, now()),
        )


def feed_generator(user_id: int, batch: int = FEED_BATCH) -> Iterator[List[Post]]:
    """Generator: yields the feed in batches (lazy loading)."""
    offset = 0
    while True:
        with db() as c:
            rows = c.execute(
                """
                SELECT p.*, u.username,
                  (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) AS likes,
                  (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id AND l.user_id=?) AS mine,
                  (SELECT COUNT(*) FROM comments cm WHERE cm.post_id=p.id) AS ccount
                FROM posts p JOIN users u ON u.id=p.user_id
                ORDER BY p.id DESC LIMIT ? OFFSET ?
                """,
                (user_id, batch, offset),
            ).fetchall()
        if not rows:
            return
        yield [
            Post(r["id"], r["user_id"], r["username"], r["content"], r["created_at"],
                 r["updated_at"], r["likes"], bool(r["mine"]), r["ccount"])
            for r in rows
        ]
        offset += batch


@login_required
def create_post(content: str) -> str:
    content = content.strip()
    if not content:
        return "Post cannot be empty."
    if len(content) > MAX_POST_LEN:
        return f"Max {MAX_POST_LEN} characters."
    with db() as c:
        c.execute(
            "INSERT INTO posts(user_id,content,created_at) VALUES(?,?,?)",
            (me().id, content, now()),
        )
    return ""


def _post_owner(post_id: int) -> Optional[int]:
    with db() as c:
        r = c.execute("SELECT user_id FROM posts WHERE id=?", (post_id,)).fetchone()
    return r["user_id"] if r else None


@login_required
def edit_post(post_id: int, content: str) -> str:
    content = content.strip()
    if not content or len(content) > MAX_POST_LEN:
        return "Invalid content."
    if _post_owner(post_id) != me().id:  # ownership check (admins moderate by deleting)
        return "You can only edit your own posts."
    with db() as c:
        c.execute(
            "UPDATE posts SET content=?, updated_at=? WHERE id=?",
            (content, now(), post_id),
        )
    return ""


@login_required
def delete_post(post_id: int) -> str:
    owner = _post_owner(post_id)
    if owner is None:
        return "Post not found."
    if owner != me().id and not me().is_admin:
        return "You cannot delete this post."
    with db() as c:
        c.execute("DELETE FROM posts WHERE id=?", (post_id,))
    return ""


@login_required
def toggle_like(post_id: int) -> None:
    uid = me().id
    with db() as c:
        exists = c.execute(
            "SELECT 1 FROM likes WHERE post_id=? AND user_id=?", (post_id, uid)
        ).fetchone()
        if exists:
            c.execute("DELETE FROM likes WHERE post_id=? AND user_id=?", (post_id, uid))
            return
        c.execute("INSERT INTO likes(post_id,user_id) VALUES(?,?)", (post_id, uid))
    owner = _post_owner(post_id)
    if owner and owner != uid:
        notify(owner, f"❤️ {me().username} liked your post #{post_id}")


@login_required
def add_comment(post_id: int, content: str) -> str:
    content = content.strip()
    if not content or len(content) > MAX_COMMENT_LEN:
        return "Comment must be 1-300 characters."
    with db() as c:
        c.execute(
            "INSERT INTO comments(post_id,user_id,content,created_at) VALUES(?,?,?,?)",
            (post_id, me().id, content, now()),
        )
    owner = _post_owner(post_id)
    if owner and owner != me().id:
        notify(owner, f"💬 {me().username} commented on your post #{post_id}")
    return ""


def get_comments(post_id: int) -> List[Comment]:
    with db() as c:
        rows = c.execute(
            """SELECT cm.*, u.username FROM comments cm
               JOIN users u ON u.id=cm.user_id WHERE post_id=? ORDER BY cm.id""",
            (post_id,),
        ).fetchall()
    return [Comment(r["id"], r["post_id"], r["username"], r["content"], r["created_at"]) for r in rows]


def list_users(exclude_id: Optional[int] = None) -> List[sqlite3.Row]:
    with db() as c:
        return c.execute(
            "SELECT id,username,role,created_at FROM users WHERE id != ? ORDER BY username",
            (exclude_id or -1,),
        ).fetchall()


@login_required
def send_message(receiver_id: int, content: str) -> str:
    content = content.strip()
    if not content or len(content) > MAX_MSG_LEN:
        return "Message must be 1-500 characters."
    with db() as c:
        if not c.execute("SELECT 1 FROM users WHERE id=?", (receiver_id,)).fetchone():
            return "User not found."
        c.execute(
            "INSERT INTO messages(sender_id,receiver_id,content,created_at) VALUES(?,?,?,?)",
            (me().id, receiver_id, content, now()),
        )
    notify(receiver_id, f"✉️ New message from {me().username}")
    return ""


@login_required
def get_conversation(other_id: int) -> List[Message]:
    uid = me().id
    with db() as c:
        rows = c.execute(
            """SELECT * FROM messages
               WHERE (sender_id=? AND receiver_id=?) OR (sender_id=? AND receiver_id=?)
               ORDER BY id""",
            (uid, other_id, other_id, uid),
        ).fetchall()
        c.execute(
            "UPDATE messages SET is_read=1 WHERE sender_id=? AND receiver_id=?",
            (other_id, uid),
        )
    return [Message(r["id"], r["sender_id"], r["receiver_id"], r["content"], r["created_at"]) for r in rows]


def unread_notifications(uid: int) -> int:
    with db() as c:
        return c.execute(
            "SELECT COUNT(*) FROM notifications WHERE user_id=? AND is_read=0", (uid,)
        ).fetchone()[0]


def unread_messages(uid: int) -> int:
    with db() as c:
        return c.execute(
            "SELECT COUNT(*) FROM messages WHERE receiver_id=? AND is_read=0", (uid,)
        ).fetchone()[0]


def change_token() -> tuple:
    """Cheap fingerprint of the database used for real-time refresh."""
    with db() as c:
        return c.execute(
            """SELECT
                 (SELECT COALESCE(MAX(id),0) FROM posts),
                 (SELECT COUNT(*) FROM posts),
                 (SELECT COUNT(*) FROM likes),
                 (SELECT COUNT(*) FROM comments),
                 (SELECT COALESCE(MAX(id),0) FROM messages),
                 (SELECT COALESCE(MAX(id),0) FROM notifications),
                 (SELECT COALESCE(MAX(updated_at),'') FROM posts)"""
        ).fetchone()[:]


# --------------------------------------------------------------------------
# UI
# --------------------------------------------------------------------------
def inject_css() -> None:
    st.markdown(
        """
        <style>
        .ch-title{font-size:2rem;font-weight:800;
          background:linear-gradient(45deg,#f09433,#dc2743,#bc1888);
          -webkit-background-clip:text;-webkit-text-fill-color:transparent;}
        .ch-meta{color:#888;font-size:.8rem}
        </style>
        """,
        unsafe_allow_html=True,
    )


def auth_page() -> None:
    st.markdown('<div class="ch-title">🔗 ConnectHub</div>', unsafe_allow_html=True)
    st.caption("Private social network for members of this LAN")
    tab_login, tab_reg = st.tabs(["Login", "Register"])
    with tab_login:
        with st.form("login"):
            u = st.text_input("Username")
            p = st.text_input("Password", type="password")
            if st.form_submit_button("Login", use_container_width=True):
                user = login_user(u, p)
                if user:
                    st.session_state["user"] = user
                    st.session_state["token"] = change_token()
                    st.rerun()
                else:
                    st.error("Invalid username or password.")
    with tab_reg:
        with st.form("register"):
            u = st.text_input("Choose a username")
            p = st.text_input("Choose a password", type="password")
            p2 = st.text_input("Confirm password", type="password")
            if st.form_submit_button("Create account", use_container_width=True):
                if p != p2:
                    st.error("Passwords do not match.")
                else:
                    err = register_user(u, p)
                    if err:
                        st.error(err)
                    else:
                        st.success("Account created. You can log in now.")


@st.fragment(run_every=REFRESH_SECONDS)
def live_watcher() -> None:
    """Polls the DB; when something changed, refreshes the whole app (real-time feel)."""
    if "user" not in st.session_state:
        return
    new = change_token()
    if new != st.session_state.get("token"):
        st.session_state["token"] = new
        st.rerun(scope="app")


@login_required
def sidebar() -> str:
    user = me()
    with st.sidebar:
        st.markdown('<div class="ch-title">🔗 ConnectHub</div>', unsafe_allow_html=True)
        st.write(f"Signed in as **{user.username}**" + (" 🛡️" if user.is_admin else ""))
        n_notif = unread_notifications(user.id)
        n_msg = unread_messages(user.id)
        pages = [
            "🏠 Feed",
            "🌐 Network",
            "✍️ New Post",
            f"✉️ Messages ({n_msg})",
            f"🔔 Notifications ({n_notif})",
        ]
        if user.is_admin:
            pages.append("🛡️ Admin")
        choice = st.radio("Navigate", pages, label_visibility="collapsed")
        st.divider()
        if st.button("Logout", use_container_width=True):
            for k in list(st.session_state.keys()):
                del st.session_state[k]
            st.rerun()
        st.caption(f"Your IP: {client_ip() or 'unknown'}")
    return choice


def render_post(post: Post) -> None:
    user = me()
    with st.container(border=True):
        edited = f" · edited {post.updated_at}" if post.updated_at else ""
        st.markdown(f"**@{post.username}**  <span class='ch-meta'>{post.created_at}{edited}</span>",
                    unsafe_allow_html=True)
        st.write(post.content)

        c1, c2, c3, c4 = st.columns([1.2, 1.4, 1, 1])
        if c1.button(f"{'❤️' if post.liked_by_me else '🤍'} {post.likes}", key=f"like{post.id}"):
            toggle_like(post.id)
            st.rerun()
        c2.caption(f"💬 {post.comment_count} comments")

        can_edit = post.user_id == user.id
        can_delete = can_edit or user.is_admin
        if can_delete and c4.button("🗑️ Delete", key=f"del{post.id}"):
            err = delete_post(post.id)
            if err:
                st.error(err)
            else:
                st.rerun()

        if can_edit:
            with st.expander("✏️ Edit"):
                new_text = st.text_area("Edit your post", post.content,
                                        key=f"edit_text{post.id}", max_chars=MAX_POST_LEN)
                if st.button("Save changes", key=f"save{post.id}"):
                    err = edit_post(post.id, new_text)
                    if err:
                        st.error(err)
                    else:
                        st.rerun()

        with st.expander(f"Comments ({post.comment_count})"):
            for cm in get_comments(post.id):
                st.markdown(f"**@{cm.username}** {cm.content}  \n<span class='ch-meta'>{cm.created_at}</span>",
                            unsafe_allow_html=True)
            with st.form(f"cform{post.id}", clear_on_submit=True):
                text = st.text_input("Add a comment", max_chars=MAX_COMMENT_LEN,
                                     key=f"ctext{post.id}", label_visibility="collapsed",
                                     placeholder="Write a comment...")
                if st.form_submit_button("Comment"):
                    err = add_comment(post.id, text)
                    if err:
                        st.error(err)
                    else:
                        st.rerun()


@login_required
def feed_page() -> None:
    st.subheader("🏠 Home Feed")
    pages_shown = st.session_state.setdefault("feed_pages", 1)
    gen = feed_generator(me().id)
    shown = 0
    exhausted = False
    for _ in range(pages_shown):
        try:
            batch = next(gen)
        except StopIteration:
            exhausted = True
            break
        for post in batch:
            render_post(post)
            shown += 1
    if shown == 0:
        st.info("No posts yet. Be the first to post!")
    elif not exhausted:
        if st.button("Load more"):
            st.session_state["feed_pages"] = pages_shown + 1
            st.rerun()


@login_required
def network_page() -> None:
    st.subheader("🌐 ConnectHub Network")
    members = list_users()
    st.caption(f"{len(members)} registered member{'s' if len(members) != 1 else ''}")
    if not members:
        st.info("No other members have joined yet.")
        return
    for member in members:
        with st.container(border=True):
            st.markdown(f"**@{member['username']}**")
            st.caption(
                f"{'Admin' if member['role'] == 'admin' else 'Member'} · "
                f"Joined {member['created_at']}"
            )


@login_required
def new_post_page() -> None:
    st.subheader("✍️ Create Post")
    text = st.text_area("What's on your mind?", max_chars=MAX_POST_LEN,
                        height=150, key="new_post_text")
    if st.toggle("Preview before publishing", value=True):
        if text.strip():
            with st.container(border=True):
                st.markdown(f"**@{me().username}** <span class='ch-meta'>just now (preview)</span>",
                            unsafe_allow_html=True)
                st.write(text)
        else:
            st.caption("Your preview appears here.")
    if st.button("🚀 Publish to LAN feed", type="primary"):
        err = create_post(text)
        if err:
            st.error(err)
        else:
            st.session_state["new_post_text"] = ""
            st.session_state["feed_pages"] = 1
            st.success("Published! Everyone on the LAN can see it.")
            st.rerun()


@login_required
def messages_page() -> None:
    st.subheader("✉️ Private Messages")
    others = list_users(me().id)
    if not others:
        st.info("No other members yet.")
        return
    names = {u["username"]: u["id"] for u in others}
    who = st.selectbox("Chat with", list(names.keys()))
    other_id = names[who]
    for m in get_conversation(other_id):
        role = "user" if m.sender_id == me().id else "assistant"
        with st.chat_message(role):
            st.write(m.content)
            st.caption(m.created_at)
    text = st.chat_input(f"Message {who}...", max_chars=MAX_MSG_LEN)
    if text:
        err = send_message(other_id, text)
        if err:
            st.error(err)
        else:
            st.rerun()


@login_required
def notifications_page() -> None:
    st.subheader("🔔 Notifications")
    with db() as c:
        rows = c.execute(
            "SELECT * FROM notifications WHERE user_id=? ORDER BY id DESC LIMIT 50",
            (me().id,),
        ).fetchall()
        c.execute("UPDATE notifications SET is_read=1 WHERE user_id=?", (me().id,))
    if not rows:
        st.info("Nothing new.")
    for r in rows:
        st.write(f"{'🆕 ' if not r['is_read'] else ''}{r['text']}  \n`{r['created_at']}`")


@admin_required
def admin_page() -> None:
    st.subheader("🛡️ Admin Panel")
    st.write("**Members**")
    for u in list_users():
        c1, c2 = st.columns([3, 1])
        c1.write(f"@{u['username']} ({u['role']}) · joined {u['created_at']}")
        if u["role"] != "admin" and c2.button("Remove", key=f"rm{u['id']}"):
            with db() as c:
                c.execute("DELETE FROM users WHERE id=?", (u["id"],))
            st.rerun()
    st.divider()
    st.caption("To moderate a post, use the 🗑️ Delete button on it in the Feed.")
    st.write("**Network policy**")
    st.code("\n".join(str(n) for n in ALLOWED_SUBNETS))


def main() -> None:
    init_db()
    inject_css()
    if not ip_allowed():
        st.error("🚫 Access denied. ConnectHub only works on the approved LAN.")
        st.stop()
    if "user" not in st.session_state:
        auth_page()
        return
    page = sidebar()
    live_watcher()
    if page.startswith("🏠"):
        feed_page()
    elif page.startswith("🌐"):
        network_page()
    elif page.startswith("✍️"):
        new_post_page()
    elif page.startswith("✉️"):
        messages_page()
    elif page.startswith("🔔"):
        notifications_page()
    elif page.startswith("🛡️"):
        admin_page()


main()