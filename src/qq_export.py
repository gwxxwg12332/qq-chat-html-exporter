# -*- coding: utf-8 -*-
"""
QQ 聊天记录导出工具（通用版）

给别人用：把 exe 发给对方，对方右键「以管理员身份运行」，工具会：
  1. 自动找到本机 QQ 的账号数据目录
  2. 从正在运行的 QQ 进程内存里提取数据库密钥（不上传、不联网）
  3. 解密本地数据库，解析所有会话/消息/图片/语音/表情/合并转发
  4. 生成一个和 QQ 界面相似的单文件 HTML，可筛选、节选、再导出

支持三种导出范围：本机全部 / 指定会话 / 纯文字。
支持引导式加载云端历史：在 QQ 里上翻聊天后重跑即可把新落库的消息纳入导出。
"""
import base64
import ctypes
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from collections import defaultdict
from ctypes import wintypes
from datetime import datetime

import numpy as np
import sqlcipher3

# ----------------------------------------------------------------------------
# 路径工具：兼容 PyInstaller onefile（sys._MEIPASS）与源码运行
# ----------------------------------------------------------------------------
def app_dir():
    return getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))


def tool_path(name):
    return os.path.join(app_dir(), 'tools', name)


def out_dir():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def say(msg=''):
    print(msg, flush=True)


# ----------------------------------------------------------------------------
# 1. 权限与 QQ 进程
# ----------------------------------------------------------------------------
def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


class MBI(ctypes.Structure):
    _fields_ = [
        ('BaseAddress', ctypes.c_void_p),
        ('AllocationBase', ctypes.c_void_p),
        ('AllocationProtect', wintypes.DWORD),
        ('RegionSize', ctypes.c_size_t),
        ('State', wintypes.DWORD),
        ('Protect', wintypes.DWORD),
        ('Type', wintypes.DWORD),
    ]


def qq_pids():
    pids = []
    for name in ('QQ.exe',):
        try:
            out = subprocess.check_output(
                ['tasklist', '/FI', 'IMAGENAME eq ' + name, '/FO', 'CSV', '/NH'],
                stderr=subprocess.DEVNULL,
            ).decode('utf-8', 'replace')
        except Exception:
            continue
        pids += [int(m.group(1)) for m in re.finditer(r'"QQ\.exe","(\d+)"', out)]
    return pids


def read_regions(pid, max_region=256 * 1024 * 1024):
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(0x0400 | 0x0010, False, pid)
    if not h:
        return
    addr = 0
    sz = ctypes.sizeof(MBI)
    try:
        while addr < 0x7FFFFFFFFFFF:
            m = MBI()
            if not k32.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(m), sz):
                break
            base = m.BaseAddress or 0
            if m.State == 0x1000 and m.Protect in (0x01, 0x04, 0x20, 0x40):
                n = m.RegionSize
                if 0 < n <= max_region:
                    buf = ctypes.create_string_buffer(n)
                    rd = ctypes.c_size_t(0)
                    if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, n, ctypes.byref(rd)):
                        yield buf.raw[:rd.value]
            nxt = base + m.RegionSize
            if nxt <= addr:
                break
            addr = nxt
    finally:
        k32.CloseHandle(h)


# ----------------------------------------------------------------------------
# 2. 找 QQ 账号目录
# ----------------------------------------------------------------------------
def find_qq_accounts():
    """返回 [(账号目录 nt_qq 路径, QQ号/目录名, nt_db路径, nt_data路径)]"""
    roots = []
    userprof = os.environ.get('USERPROFILE', '')
    candidates = [
        os.path.join(userprof, 'Documents', 'Tencent Files'),
        os.path.join(userprof, 'Tencent Files'),
    ]
    seen = set()
    for base in candidates:
        if not os.path.isdir(base):
            continue
        try:
            names = os.listdir(base)
        except Exception:
            continue
        for name in names:
            ntqq = os.path.join(base, name, 'nt_qq')
            ntdb = os.path.join(ntqq, 'nt_db')
            db = os.path.join(ntdb, 'nt_msg.db')
            if os.path.isfile(db):
                key = os.path.normcase(os.path.abspath(ntqq))
                if key not in seen:
                    seen.add(key)
                    roots.append((ntqq, name, ntdb, os.path.join(ntqq, 'nt_data')))
    return roots


# ----------------------------------------------------------------------------
# 3. 密钥提取
# ----------------------------------------------------------------------------
HDR = 1024
KEY_LEN = 16
SPECIAL = b'!@#$%^&*()-_=+[]{};:,.<>?/|\\`~'


def strip_header(src, dst):
    with open(src, 'rb') as fi, open(dst, 'wb') as fo:
        fi.seek(HDR)
        shutil.copyfileobj(fi, fo)


def _silence_stderr():
    """SQLCipher 会把每次口令失败打到 stderr（C 层），用 fd 重定向压掉。"""
    try:
        return os.open(os.devnull, os.O_WRONLY)
    except Exception:
        return None


def validate(clean_db, key_bytes, nullfd=None):
    """校验候选口令；返回 True 表示口令正确。"""
    key = key_bytes.decode('ascii')
    c = None
    saved = None
    try:
        if nullfd is not None:
            saved = os.dup(2)
            os.dup2(nullfd, 2)
        c = sqlcipher3.connect(clean_db, timeout=1)
        c.execute("PRAGMA key='%s'" % key.replace("'", "''"))
        c.execute('PRAGMA kdf_iter=4000')
        c.execute('PRAGMA cipher_page_size=4096')
        c.execute('PRAGMA cipher_hmac_algorithm=HMAC_SHA1')
        return c.execute('SELECT count(*) FROM sqlite_master').fetchone()[0] > 0
    except Exception:
        return False
    finally:
        if saved is not None:
            os.dup2(saved, 2)
            os.close(saved)
        if c is not None:
            try:
                c.close()
            except Exception:
                pass


def priority_candidates(chunks, limit=4000):
    markers = (b'HMAC_SHA1', b'cipher_page_size', b'1.1.0.1', b'com.tencent.qq')
    out = []
    for blob in chunks:
        for mk in markers:
            pos = 0
            while True:
                i = blob.find(mk, pos)
                if i < 0:
                    break
                lo, hi = max(0, i - 4096), min(len(blob), i + 4096)
                for m in re.finditer(rb'[\x20-\x7e]{16}', blob[lo:hi]):
                    s = m.group()
                    if (any(c in SPECIAL for c in s)
                            and re.search(rb'[A-Za-z]', s)
                            and re.search(rb'[0-9]', s)):
                        out.append(s)
                pos = i + 1
                if len(out) >= limit:
                    return list(dict.fromkeys(out))
    return list(dict.fromkeys(out))


def extract_candidates(chunks, progress=None):
    special = np.zeros(256, dtype=bool)
    for c in SPECIAL:
        special[c] = True
    alpha = np.zeros(256, dtype=bool)
    for c in range(65, 91):
        alpha[c] = True
    for c in range(97, 123):
        alpha[c] = True
    digit = np.zeros(256, dtype=bool)
    for c in range(48, 58):
        digit[c] = True
    found = set()
    for ci, blob in enumerate(chunks):
        if len(blob) < KEY_LEN:
            continue
        a = np.frombuffer(blob, dtype=np.uint8)
        N = len(a)
        printable = (a >= 32) & (a <= 126)
        CHUNK = 32_000_000
        for start in range(0, N - KEY_LEN, CHUNK):
            end = min(start + CHUNK, N - KEY_LEN)
            seg = a[start:end + KEY_LEN]
            m = len(seg) - (KEY_LEN - 1)
            if m <= 0:
                continue
            ok = np.ones(m, dtype=bool)
            for k in range(KEY_LEN):
                ok &= printable[start + k:start + k + m]
            idx = np.nonzero(ok)[0]
            if idx.size == 0:
                continue
            win = seg[idx[:, None] + np.arange(KEY_LEN)]
            mask = (special[win].any(1)) & (alpha[win].any(1)) & (digit[win].any(1))
            for row in win[mask]:
                found.add(row.tobytes())
        if progress and ci % 10 == 0:
            progress('扫描内存块 %d，候选 %d 个' % (ci, len(found)))
    return found


def find_key(ntdb, progress):
    pids = qq_pids()
    if not pids:
        raise RuntimeError('没有检测到正在运行的 QQ。请先登录 QQ 并保持打开，再运行本工具。')
    tmp = tempfile.mkdtemp(prefix='qqkey-')
    clean = os.path.join(tmp, 'probe.db')
    try:
        strip_header(os.path.join(ntdb, 'nt_msg.db'), clean)
        chunks = []
        for pid in pids:
            for blob in read_regions(pid):
                chunks.append(blob)
        fast = priority_candidates(chunks)
        progress('快速候选 %d 个，校验中…' % len(fast))
        nullfd = _silence_stderr()
        try:
            for k in fast:
                if validate(clean, k, nullfd):
                    return k.decode('ascii')
            cands = extract_candidates(chunks, progress)
            progress('全量候选 %d 个，校验中…' % len(cands))
            for i, k in enumerate(sorted(cands)):
                if validate(clean, k, nullfd):
                    return k.decode('ascii')
                if i and i % 1000 == 0:
                    progress('已校验 %d/%d' % (i, len(cands)))
        finally:
            if nullfd is not None:
                os.close(nullfd)
        return None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def decrypt_dbs(ntdb, key, workdir):
    os.makedirs(workdir, exist_ok=True)
    done = []
    for name in ('nt_msg.db', 'profile_info.db', 'group_info.db'):
        src = os.path.join(ntdb, name)
        if not os.path.isfile(src):
            continue
        clean = os.path.join(workdir, '_clean_' + name)
        dst = os.path.join(workdir, name)
        strip_header(src, clean)
        if os.path.exists(dst):
            os.remove(dst)
        c = sqlcipher3.connect(clean)
        try:
            c.execute("PRAGMA key='%s'" % key.replace("'", "''"))
            c.execute('PRAGMA kdf_iter=4000')
            c.execute('PRAGMA cipher_page_size=4096')
            c.execute('PRAGMA cipher_hmac_algorithm=HMAC_SHA1')
            c.execute("ATTACH DATABASE ? AS plaintext KEY ''", (dst,))
            c.execute("SELECT sqlcipher_export('plaintext')")
            c.execute('DETACH DATABASE plaintext')
            done.append(name)
        finally:
            c.close()
            if os.path.exists(clean):
                os.remove(clean)
    return done


# ----------------------------------------------------------------------------
# 4. protobuf 解析（来自 export_qq_nt.py）
# ----------------------------------------------------------------------------
def rd_varint(b, i):
    r = 0
    s = 0
    while i < len(b):
        x = b[i]
        i += 1
        r |= (x & 0x7F) << s
        if not (x & 0x80):
            return r, i
        s += 7
        if s > 63:
            raise ValueError('varint too long')
    raise ValueError('truncated varint')


def pb_parse(b):
    i = 0
    out = []
    while i < len(b):
        try:
            key, i = rd_varint(b, i)
        except ValueError:
            return out
        f, w = key >> 3, key & 7
        if w == 0:
            try:
                v, i = rd_varint(b, i)
            except ValueError:
                return out
            out.append((f, w, v))
        elif w == 2:
            try:
                ln, i = rd_varint(b, i)
            except ValueError:
                return out
            if i + ln > len(b):
                return out
            out.append((f, w, b[i:i + ln]))
            i += ln
        elif w == 5:
            if i + 4 > len(b):
                return out
            out.append((f, w, int.from_bytes(b[i:i + 4], 'little')))
            i += 4
        elif w == 1:
            if i + 8 > len(b):
                return out
            out.append((f, w, int.from_bytes(b[i:i + 8], 'little')))
            i += 8
        else:
            return out
    return out


def pb_map(b):
    d = defaultdict(list)
    for f, w, v in pb_parse(b):
        d[f].append(v)
    return d


def pb_text(b):
    if not isinstance(b, (bytes, bytearray)):
        return None
    try:
        s = bytes(b).decode('utf-8')
    except Exception:
        return None
    if not s:
        return None
    if all(ord(ch) >= 0x20 or ch in '\n\t\r' for ch in s):
        return s
    return None


KIND_NAMES = {
    1: 'text', 2: 'image', 3: 'file', 4: 'voice', 5: 'video', 6: 'face',
    7: 'reply', 8: 'system', 9: 'redpacket', 10: 'ark', 11: 'marketface',
    14: 'markdown', 17: 'keyboard', 21: 'unknown21', 26: 'unknown26',
    28: 'unknown28', 49: 'unknown49',
}


def human_size(n):
    try:
        n = float(n)
    except Exception:
        return ''
    for unit in ('B', 'KB', 'MB', 'GB'):
        if n < 1024 or unit == 'GB':
            return ('%.0f%s' % (n, unit)) if unit == 'B' else ('%.1f%s' % (n, unit))
        n /= 1024.0
    return ''


GTIP_TAG = re.compile(r'<(nor|qq|title|tips|url|nick)\b([^>]*)/?>')


def gtip_to_text(xml):
    if not xml:
        return ''
    parts = []
    for m in GTIP_TAG.finditer(xml):
        attrs = m.group(2) or ''
        mt = re.search(r'txt="([^"]*)"', attrs)
        txt = mt.group(1) if mt else None
        if m.group(1) == 'qq':
            mp = re.search(r'jp="([^"]*)"', attrs)
            if mp and mp.group(1):
                txt = mp.group(1)
        if txt:
            parts.append(txt)
    import html as _html
    out = _html.unescape(''.join(parts)).strip()
    if out:
        return out
    out = re.sub(r'<[^>]+>', '', xml)
    return re.sub(r'\s+', ' ', out).strip()[:300]


def json_items_text(raw):
    if not raw:
        return ''
    try:
        j = json.loads(raw)
    except Exception:
        return ''
    parts = []
    for it in j.get('items') or []:
        if isinstance(it, dict):
            for k in ('txt', 'text'):
                v = it.get(k)
                if isinstance(v, str) and v.strip():
                    parts.append(v.strip())
                    break
    return ' '.join(parts).strip()


def render_reply_target(inner):
    m = pb_map(inner)
    t = (m.get(45002) or [None])[0]
    for k in (45101, 45102, 45103):
        for v in m.get(k, []):
            s = pb_text(v)
            if s:
                return s
    for k in (45402, 45424):
        for v in m.get(k, []):
            s = pb_text(v)
            if s:
                return '[' + str(KIND_NAMES.get(t, t)) + '] ' + s
    return '[' + str(KIND_NAMES.get(t, t)) + ']'


def render_element(inner):
    m = pb_map(inner)
    t = (m.get(45002) or [None])[0]
    kind = KIND_NAMES.get(t, 'type%s' % t)

    def first_text(*fields):
        for f in fields:
            for v in m.get(f, []):
                s = pb_text(v)
                if s:
                    return s
        return None

    if t == 1:
        return kind, first_text(45101) or ''
    if t == 2:
        fn = first_text(45402, 45424)
        w = (m.get(45411) or [None])[0]
        h = (m.get(45412) or [None])[0]
        dim = (' %sx%s' % (w, h)) if (w and h) else ''
        sub = first_text(45815)
        if sub and not fn:
            return kind, sub
        return kind, ('[图片] ' + (fn or '') + dim).strip()
    if t == 3:
        fn = first_text(45402)
        sz = (m.get(45405) or [None])[0]
        return kind, ('[文件] ' + (fn or '') + ' (' + human_size(sz) + ')').strip()
    if t == 4:
        return kind, ('[语音] ' + (first_text(45402) or '')).strip()
    if t == 5:
        fn = first_text(45402)
        dur = (m.get(45410) or [None])[0]
        return kind, ('[视频] ' + (fn or '') + ((' %ss' % dur) if dur else '')).strip()
    if t == 6:
        name = first_text(47602)
        fid = (m.get(47601) or [None])[0]
        return kind, ('[表情] ' + name) if name else ('[表情/%s]' % fid)
    if t == 7:
        quote = ''
        for v in m.get(47423, []):
            quote = render_reply_target(v)
        return kind, ('[回复 ' + quote + ']') if quote else '[回复]'
    if t == 8:
        gt = first_text(48214) or first_text(48217)
        if gt:
            txt = gtip_to_text(gt)
            if txt:
                return kind, '[系统] ' + txt
        js = first_text(48271)
        if js:
            txt = json_items_text(js)
            if txt:
                return kind, '[系统] ' + txt
        name = first_text(47705) or first_text(47714)
        act = (first_text(47713) or '').replace('\t', ' ').strip()
        if name and act:
            return kind, '[系统] ' + name + ' ' + act
        if act:
            return kind, '[系统] ' + act
        who = first_text(48504)
        return kind, ('[系统] ' + who) if who else '[系统]'
    if t == 9:
        return kind, ('[QQ红包] ' + (first_text(48448, 48443) or '')).strip()
    if t == 10:
        raw = first_text(47901)
        if raw:
            try:
                j = json.loads(raw)
                for k in ('prompt', 'desc', 'title', 'summary'):
                    if isinstance(j.get(k), str) and j[k]:
                        return kind, '[卡片] ' + j[k][:120]
                return kind, '[卡片] ' + str(j.get('app') or '')
            except Exception:
                return kind, '[卡片]'
        return kind, '[卡片]'
    if t == 11:
        return kind, ('[表情] ' + (first_text(80900) or '')).strip()
    if t == 14:
        s = re.sub(r'^\[\]\([^)]*\)\s*', '', first_text(48701) or '')
        return kind, '[MD] ' + re.sub(r'\s+', ' ', s)[:200]
    if t == 17:
        lab = None
        for v in m.get(48751, []):
            mm = pb_map(v)
            for f in (48755, 48771):
                for x in mm.get(f, []):
                    s = pb_text(x)
                    if s:
                        lab = s
        return kind, ('[按钮] ' + (lab or '')).strip()
    return kind, '[' + str(kind) + ']'


def load_names(acct_dir):
    uid2name = {}
    p = os.path.join(acct_dir, 'profile_info.db')
    if os.path.exists(p):
        try:
            c = sqlite3.connect('file:%s?immutable=1' % p, uri=True)
            for uid, uin, nick, remark in c.execute(
                    'select [1000],[1002],[20002],[20009] from profile_info_v6'):
                if uid:
                    uid2name[uid] = ((nick or '').strip(), (remark or '').strip(), uin)
            c.close()
        except Exception:
            pass
    gid2name = {}
    p = os.path.join(acct_dir, 'group_info.db')
    if os.path.exists(p):
        try:
            c = sqlite3.connect('file:%s?immutable=1' % p, uri=True)
            for gid, name in c.execute('select [60001],[60007] from group_list'):
                if gid and name:
                    gid2name[str(gid)] = name
            c.close()
        except Exception:
            pass
    return uid2name, gid2name


# ----------------------------------------------------------------------------
# 5. 媒体还原
# ----------------------------------------------------------------------------
def mime_of(data):
    if data[:8] == b'\x89PNG\r\n\x1a\n':
        return 'image/png'
    if data[:3] == b'\xff\xd8\xff':
        return 'image/jpeg'
    if data[:6] in (b'GIF87a', b'GIF89a'):
        return 'image/gif'
    if data[4:8] == b'ftyp':
        return 'image/avif'
    if data[:4] == b'RIFF' and data[8:12] == b'WEBP':
        return 'image/webp'
    return None


class MediaStore:
    def __init__(self, ntdata, with_media=True):
        self.root = ntdata or ''
        self.with_media = with_media
        self.pic_index = defaultdict(list)
        self.ptt_index = {}
        self.img_cache = {}
        self.emoji_cache = {}
        self.voice_cache = {}
        self.emoji_root = os.path.join(self.root, 'Emoji', 'BaseEmojiSyastems', 'EmojiSystermResource')
        if with_media and self.root:
            for dp, _ds, fs in os.walk(self.root):
                for f in fs:
                    low = f.lower()
                    m = re.match(r'([0-9a-f]{32})', low)
                    if m:
                        self.pic_index[m.group(1)].append(os.path.join(dp, f))
                    m2 = re.match(r'([0-9a-f]{32})\.amr$', low)
                    if m2:
                        self.ptt_index[m2.group(1)] = os.path.join(dp, f)
        self.counts = defaultdict(int)

    def image_uri(self, md5hex):
        if not self.with_media or not md5hex:
            return None
        if md5hex in self.img_cache:
            return self.img_cache[md5hex]
        paths = self.pic_index.get(md5hex, [])
        paths.sort(key=lambda p: (0 if os.sep + 'thumb' + os.sep in p.lower() else 1,
                                  os.path.getsize(p)))
        uri = None
        for p in paths[:3]:
            try:
                data = open(p, 'rb').read()
                mime = mime_of(data)
                if mime:
                    uri = 'data:%s;base64,%s' % (mime, base64.b64encode(data).decode())
                    self.counts['img'] += 1
                    break
            except Exception:
                pass
        self.img_cache[md5hex] = uri
        return uri

    def emoji_uri(self, eid):
        if not self.with_media or not eid:
            return None
        eid = str(eid)
        if eid in self.emoji_cache:
            return self.emoji_cache[eid]
        root = os.path.join(self.emoji_root, eid)
        uri = None
        for sub in ('png', 'apng'):
            for fn in (eid + '.png', eid + '_0.png'):
                p = os.path.join(root, sub, fn)
                if os.path.exists(p):
                    try:
                        data = open(p, 'rb').read()
                        mime = mime_of(data) or 'image/png'
                        uri = 'data:%s;base64,%s' % (mime, base64.b64encode(data).decode())
                        self.counts['emoji'] += 1
                    except Exception:
                        pass
                    if uri:
                        break
            if uri:
                break
        self.emoji_cache[eid] = uri
        return uri

    def voice_uri(self, md5hex):
        if not self.with_media or not md5hex or md5hex not in self.ptt_index:
            return None
        if md5hex in self.voice_cache:
            return self.voice_cache[md5hex]
        src = self.ptt_index[md5hex]
        tmp = os.path.join(tempfile.gettempdir(), 'qqvoice_' + md5hex + '.mp3')
        uri = None
        try:
            decoder = tool_path('silk_v3_decoder.exe')
            lame = tool_path('lame.exe')
            pcm = os.path.join(tempfile.gettempdir(), 'qqvoice_' + md5hex + '.pcm')
            subprocess.run([decoder, src, pcm], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run([lame, '-r', '-s', '24', '-m', 'm', '-q', '5', pcm, tmp],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if os.path.exists(pcm):
                os.remove(pcm)
            data = open(tmp, 'rb').read()
            uri = 'data:audio/mpeg;base64,' + base64.b64encode(data).decode()
            self.counts['voice'] += 1
        except Exception:
            pass
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)
        self.voice_cache[md5hex] = uri
        return uri

    def extract_media(self, blob):
        out = []
        for f, w, v in pb_parse(blob):
            if f != 40800 or w != 2:
                continue
            im = pb_map(v)
            t = (im.get(45002) or [None])[0]
            if t == 2:
                md = (im.get(45406) or [b''])[0]
                h = md.hex() if isinstance(md, bytes) else str(md)
                uri = self.image_uri(h)
                name = pb_text((im.get(45402) or [b''])[0]) or ''
                if uri:
                    out.append({'t': 'img', 'src': uri, 'name': name})
            elif t == 4:
                md = (im.get(45406) or [b''])[0]
                h = md.hex() if isinstance(md, bytes) else str(md)
                uri = self.voice_uri(h)
                name = pb_text((im.get(45402) or [b''])[0]) or ''
                if uri:
                    out.append({'t': 'voice', 'src': uri, 'name': name})
            elif t == 6:
                eid = (im.get(47601) or [None])[0]
                uri = self.emoji_uri(eid)
                nm = pb_text((im.get(47602) or [b''])[0]) or ''
                if uri:
                    out.append({'t': 'emoji', 'src': uri, 'name': nm.lstrip('/')})
        return out


# ----------------------------------------------------------------------------
# 6. 转发展开与正文渲染
# ----------------------------------------------------------------------------
MAX_FORWARD_DEPTH = 4
MAX_FORWARD_CHARS = 60000


def varint(n):
    b = bytearray()
    while True:
        x = n & 0x7F
        n >>= 7
        if n:
            b.append(x | 0x80)
        else:
            b.append(x)
            return bytes(b)


def ts_str(ts):
    try:
        return datetime.fromtimestamp(int(ts)).strftime('%m-%d %H:%M')
    except Exception:
        return ''


class Renderer:
    def __init__(self, media, uid2name, self_uid):
        self.media = media
        self.uid2name = uid2name
        self.self_uid = self_uid

    def display_name(self, uid):
        nick, remark, uin = self.uid2name.get(uid, ('', '', None))
        if remark:
            return remark
        if nick:
            return nick
        if uid == self.self_uid:
            return '我'
        return uid or '?'

    def ark_json(self, raw):
        try:
            return json.loads(raw)
        except Exception:
            return None

    def render_forward(self, j, full=None, media_out=None):
        meta = j.get('meta') or {}
        detail = meta.get('detail') or {}
        news = detail.get('news') or []
        source = detail.get('source') or ''
        summary = detail.get('summary') or ''
        title = '[聊天记录]'
        if source:
            title += ' · ' + str(source)
        if summary:
            title += '（' + str(summary) + '）'
        lines = [title]
        if full is not None:
            body = self.expand_forward_tree(full, 0, [0], media_out)
            if body:
                lines.extend(body)
                return '\n'.join(lines)
        for it in news:
            txt = it.get('text') if isinstance(it, dict) else str(it)
            if txt:
                lines.append('  └ ' + str(txt))
        return '\n'.join(lines)

    def render_forward_xml(self, xml, full=None, media_out=None):
        title = ''
        summary = ''
        m = re.search(r'<source[^>]*name="([^"]*)"', xml or '')
        if m:
            title = m.group(1)
        if not title:
            m = re.search(r'<title[^>]*>([^<]*)</title>', xml or '')
            if m:
                title = m.group(1)
        m = re.search(r'<summary[^>]*>([^<]*)</summary>', xml or '')
        if m:
            summary = m.group(1)
        head = '[聊天记录]'
        if title:
            head += ' · ' + title
        if summary:
            head += '（' + summary + '）'
        lines = [head]
        if full is not None:
            body = self.expand_forward_tree(full, 0, [0], media_out)
            if body:
                lines.extend(body)
                return '\n'.join(lines)
        for t in re.findall(r'<title[^>]*>([^<]*)</title>', xml or '')[1:]:
            lines.append('  └ ' + t)
        return '\n'.join(lines)

    def render_card(self, j, raw):
        if not j:
            return '[卡片] ' + (raw or '')[:120]
        title = ''
        for k in ('prompt', 'desc', 'title', 'summary'):
            v = j.get(k)
            if isinstance(v, str) and v and v != '[聊天记录]':
                title = v
                break
        lines = ['[卡片] ' + (title or str(j.get('app') or ''))]
        for it in (j.get('meta') or {}).get('news') or []:
            if not isinstance(it, dict):
                continue
            for k in ('desc', 'title', 'summary'):
                v = it.get(k)
                if isinstance(v, str) and v:
                    lines.append('  └ ' + v[:160])
                    break
        return '\n'.join(lines)

    def expand_forward_tree(self, payload, depth=0, counter=None, media_out=None):
        if counter is None:
            counter = [0]
        if depth > MAX_FORWARD_DEPTH or counter[0] > MAX_FORWARD_CHARS:
            return []
        if not isinstance(payload, bytes):
            return []
        try:
            nodes = [x for f, w, x in pb_parse(payload) if f == 40900]
        except Exception:
            return []
        out = []
        for node in nodes:
            if counter[0] > MAX_FORWARD_CHARS:
                out.append('  ' * (depth + 1) + '…（内容过长，已截断）')
                break
            m = pb_map(node)
            tsv = (m.get(40050) or [0])[0]
            nick = pb_text((m.get(40090) or [b''])[0]) or pb_text((m.get(40093) or [b''])[0]) or '?'
            prefix = '  ' * (depth + 1)
            texts = []
            for b in m.get(40800, []):
                em = pb_map(b)
                t = (em.get(45002) or [None])[0]
                if t in (2, 4, 6) and media_out is not None:
                    md = (em.get(45406) or [b''])[0]
                    h = md.hex() if isinstance(md, bytes) else str(md)
                    nm = pb_text((em.get(45402) or [b''])[0]) or ''
                    item = key = None
                    if t == 2:
                        uri = self.media.image_uri(h)
                        if uri:
                            item, key = {'t': 'img', 'src': uri, 'name': nm}, 'img:' + h
                    elif t == 4:
                        uri = self.media.voice_uri(h)
                        if uri:
                            item, key = {'t': 'voice', 'src': uri, 'name': nm}, 'voice:' + h
                    else:
                        eid = (em.get(47601) or [None])[0]
                        uri = self.media.emoji_uri(eid)
                        if uri:
                            nm = (pb_text((em.get(47602) or [b''])[0]) or '').lstrip('/')
                            item, key = {'t': 'emoji', 'src': uri, 'name': nm}, 'emoji:' + str(eid)
                    if item:
                        found = None
                        for i, x in enumerate(media_out):
                            if x.get('k') == key:
                                found = i
                                break
                        if found is None:
                            item['k'] = key
                            media_out.append(item)
                            found = len(media_out) - 1
                        texts.append('⟦M%d⟧' % found)
                        continue
                if t == 16:
                    xml = pb_text((em.get(48602) or [b''])[0])
                    if xml and 'viewMultiMsg' in xml:
                        texts.append(self.render_forward_xml(xml).split('\n')[0])
                        continue
                if t == 10:
                    raw10 = pb_text((em.get(47901) or [b''])[0])
                    j10 = self.ark_json(raw10) if raw10 else None
                    if j10 and j10.get('app') == 'com.tencent.multimsg':
                        texts.append(self.render_forward(j10).split('\n')[0])
                        continue
                if t in (21, 26):
                    call = pb_text((em.get(48157) or [b''])[0]) or pb_text((em.get(48153) or [b''])[0])
                    if call:
                        texts.append(call.strip())
                        continue
                    if em.get(48181):
                        texts.append('[QQ空间互动]')
                        continue
                try:
                    _k, txt = render_element(b)
                except Exception:
                    continue
                txt = (txt or '').strip()
                if txt in ('[卡片] [聊天记录]', '[聊天记录]', '[卡片]', '[type16]', '[unknown16]'):
                    continue
                if txt:
                    texts.append(txt)
            children = m.get(40900, [])
            if children:
                child_payload = b''.join(
                    (varint(40900 << 3 | 2) + varint(len(ch)) + ch) for ch in children)
                nested = self.expand_forward_tree(child_payload, depth + 1, counter, media_out)
                if texts:
                    line = '%s[%s] %s：%s' % (prefix, ts_str(tsv), nick, ' '.join(texts)[:160])
                    out.append(line)
                    counter[0] += len(line)
                out.extend(nested)
            else:
                body = ' '.join(texts).strip()
                if body:
                    line = '%s[%s] %s：%s' % (prefix, ts_str(tsv), nick, body)
                    out.append(line)
                    counter[0] += len(line)
        return out

    def render_text(self, blob, full40900=None, media_out=None):
        parts = []
        is_system = True
        for f, w, v in pb_parse(blob):
            if f == 40800 and w == 2:
                im = pb_map(v)
                t = (im.get(45002) or [None])[0]
                raw = pb_text((im.get(47901) or [b''])[0])
                if t == 10 and raw:
                    j = self.ark_json(raw)
                    if j and j.get('app') == 'com.tencent.multimsg':
                        parts.append(self.render_forward(j, full=full40900, media_out=media_out))
                        is_system = False
                        continue
                    if j:
                        parts.append(self.render_card(j, raw))
                        is_system = False
                        continue
                if t == 16:
                    xml = pb_text((im.get(48602) or [b''])[0])
                    if xml and 'viewMultiMsg' in xml:
                        parts.append(self.render_forward_xml(xml, full=full40900, media_out=media_out))
                        is_system = False
                        continue
                if t in (21, 26):
                    call = pb_text((im.get(48157) or [b''])[0]) or pb_text((im.get(48153) or [b''])[0])
                    if call:
                        parts.append(call.strip())
                        is_system = False
                        continue
                    if im.get(48181):
                        parts.append('[QQ空间互动]')
                        is_system = False
                        continue
                _k, txt = render_element(v)
                if txt:
                    parts.append(txt)
                if t != 8:
                    is_system = False
            elif f == 40900 and w == 2:
                parts.append('[撤回/已删除]')
        return '\n'.join(parts).strip(), is_system


# ----------------------------------------------------------------------------
# 7. 构建会话数据
# ----------------------------------------------------------------------------
def build_convs(db, acct_dir, media, progress):
    uid2name, gid2name = load_names(acct_dir)
    c = sqlite3.connect(db)
    self_uid = None
    try:
        rows = c.execute('select [40020],count(*) from c2c_msg_table '
                         'where [40010]=1 and [40020] is not null group by 1 '
                         'order by 2 desc limit 1').fetchall()
        if rows:
            self_uid = rows[0][0]
    except Exception:
        pass
    r = Renderer(media, uid2name, self_uid)

    grouped = defaultdict(list)
    total = 0
    for tbl, kind in (('c2c_msg_table', 'c2c'), ('group_msg_table', 'group')):
        cur = c.execute('select [40020],[40021],[40050],[40093],[40800],[40900] '
                        'from %s where [40800] is not null order by [40050] asc' % tbl)
        for sender, peer, ts, card, blob, raw40900 in cur:
            sender = sender.decode('utf-8', 'replace') if isinstance(sender, bytes) else (sender or '')
            peer = peer.decode('utf-8', 'replace') if isinstance(peer, bytes) else (peer or '')
            card = card.decode('utf-8', 'replace') if isinstance(card, bytes) else (card or '')
            peer = str(peer)
            label = gid2name.get(peer) or ('群%s' % peer) if kind == 'group' else r.display_name(peer)

            fwd_tree = None
            if isinstance(raw40900, bytes) and len(raw40900) > 200:
                try:
                    if any(f == 40900 for f, w, x in pb_parse(raw40900)):
                        fwd_tree = raw40900
                except Exception:
                    pass
            media_list = media.extract_media(blob)
            text, is_system = r.render_text(blob, full40900=fwd_tree,
                                            media_out=media_list if media.with_media else None)
            if not text:
                continue
            who = '系统' if is_system else r.display_name(sender)
            if kind == 'group' and card.strip() and sender != self_uid:
                who = card.strip()
            grouped[(kind, peer, label)].append([
                datetime.fromtimestamp(int(ts or 0)).strftime('%Y-%m-%d %H:%M:%S'),
                who, text, media_list,
            ])
            total += 1
    c.close()

    convs = []
    for (kind, peer, label), msgs in grouped.items():
        convs.append({
            'name': label.replace('QQ 私聊：', '').replace('QQ 群聊：', ''),
            'kind': kind, 'peer': peer, 'count': len(msgs), 'msgs': msgs,
        })
    convs.sort(key=lambda x: -x['count'])
    progress('解析完成：%d 个会话，%d 条消息' % (len(convs), total))
    return convs


# ----------------------------------------------------------------------------
# 8. HTML 生成
# ----------------------------------------------------------------------------
HTML_TEMPLATE = r'''<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>QQ 聊天记录归档</title>
<style>
:root{--bg:#f5f7fa;--panel:#fff;--line:#e4e9f0;--text:#26313d;--muted:#8a97a6;--blue:#12b7f5;--blue-dark:#0a9bd4;--bubble-in:#fff;--bubble-out:#d9ecff;--shadow:0 2px 12px rgba(30,60,90,.07)}
*{box-sizing:border-box}
body{margin:0;font-family:"PingFang SC","Microsoft YaHei",system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text);height:100vh;overflow:hidden}
.app{display:flex;height:100vh}
.sidebar{width:340px;flex:none;background:var(--panel);border-right:1px solid var(--line);display:flex;flex-direction:column}
.brand{padding:16px 20px 12px;border-bottom:1px solid var(--line)}
.brand h1{font-size:18px;margin:0 0 5px;font-weight:700;letter-spacing:.5px}
.brand p{font-size:12px;color:var(--muted);margin:0}
.brand p.sponsor{font-size:11px;margin-top:6px;color:#9aa7b4}
.brand p.sponsor a{color:var(--blue);text-decoration:none}
.brand p.sponsor a:hover{text-decoration:underline}
.filters{padding:10px 14px 8px;border-bottom:1px solid var(--line)}
input.search,input.date{width:100%;padding:8px 10px;border:1px solid var(--line);border-radius:7px;font-size:12px;outline:none;background:#fafbfd;color:var(--text);font-family:inherit}
input.search:focus,input.date:focus{border-color:var(--blue);background:#fff}
.row{display:flex;gap:6px;margin-top:7px;align-items:center}
.row input.date{flex:1;min-width:0}
.seg{display:flex;gap:4px;margin-top:7px}
.seg button{flex:1;padding:6px 0;border:1px solid var(--line);background:#fff;color:var(--muted);border-radius:6px;font-size:11px;cursor:pointer}
.seg button.on{background:var(--blue);border-color:var(--blue);color:#fff}
.mini{margin-top:7px;display:flex;gap:6px}
.mini button{flex:1;padding:6px 0;border:1px solid var(--line);background:#fff;color:#5b7a95;border-radius:6px;font-size:11px;cursor:pointer}
.mini button:hover{border-color:var(--blue);color:var(--blue)}
.export{width:100%;margin-top:8px;padding:10px;border:none;border-radius:7px;background:var(--blue);color:#fff;font-size:13px;font-weight:600;cursor:pointer}
.export:hover{background:var(--blue-dark)}
.tip{font-size:11px;color:var(--muted);margin-top:7px;line-height:1.5}
.list{overflow:auto;flex:1;padding:4px 8px 16px}
.item{padding:9px 10px;border-radius:8px;cursor:pointer;display:flex;align-items:center;gap:9px;margin:2px 0;border:1px solid transparent}
.item:hover{background:#f2f8fc}
.item.active{background:#e8f6fd;border-color:#cfe8fb}
.item.off{opacity:.45}
.item input{width:16px;height:16px;flex:none;accent-color:var(--blue);cursor:pointer}
.msgPick{width:15px;height:15px;flex:none;margin-top:10px;accent-color:var(--blue);cursor:pointer}
.item .avatar{width:34px;height:34px;flex:none;border-radius:9px;background:linear-gradient(135deg,#8ed8ff,#12b7f5);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:13px}
.item.group .avatar{background:linear-gradient(135deg,#ffd48a,#ff9f43)}
.item .meta{min-width:0;flex:1}
.item .nm{font-size:13px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.item .sub{font-size:11px;color:var(--muted);margin-top:3px}
.item .cnt{font-size:11px;color:var(--muted);background:#eef2f7;border-radius:10px;padding:2px 7px;flex:none}
.main{flex:1;display:flex;flex-direction:column;min-width:0}
.top{padding:14px 24px;background:var(--panel);border-bottom:1px solid var(--line);display:flex;align-items:center;gap:12px}
.top h2{font-size:16px;margin:0;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.top .tag{font-size:11px;color:var(--muted);background:#f0f4f8;padding:4px 9px;border-radius:12px}
.toolbar{padding:8px 24px;background:#fff;border-bottom:1px solid var(--line);display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.toolbar span{font-size:12px;color:var(--muted)}
.toolbar button{padding:5px 10px;border:1px solid var(--line);background:#fff;color:#5b7a95;border-radius:6px;font-size:11px;cursor:pointer}
.toolbar button:hover{border-color:var(--blue);color:var(--blue)}
.toolbar input{width:70px;padding:5px 8px;border:1px solid var(--line);border-radius:6px;font-size:11px;outline:none}
.anchorBtn{font-size:10px;padding:2px 6px;border:1px solid var(--line);background:#fff;color:var(--muted);border-radius:4px;cursor:pointer;margin-top:10px;flex:none}
.anchorBtn:hover,.msg.anchor .anchorBtn{background:var(--blue);border-color:var(--blue);color:#fff}
.msg.anchor{background:#fff8e1;border-radius:8px}
.msgarea{flex:1;overflow:auto;padding:24px 28px 60px}
.day{text-align:center;margin:18px 0;color:var(--muted);font-size:11px}
.msg{display:flex;margin:12px 0;gap:10px;align-items:flex-start}
.msg.out{flex-direction:row-reverse}
.msg .who{width:34px;height:34px;flex:none;border-radius:50%;background:#eef3f8;color:#5b7a95;display:flex;align-items:center;justify-content:center;font-size:12px;font-weight:600}
.msg.out .who{background:var(--blue);color:#fff}
.msg .content{max-width:75%;min-width:0}
.msg .sender{font-size:11px;color:var(--muted);margin:0 0 4px 4px}
.msg.out .sender{text-align:right;margin-right:4px}
.bubble{background:var(--bubble-in);border:1px solid var(--line);border-radius:4px 12px 12px 12px;padding:10px 13px;font-size:14px;line-height:1.6;white-space:pre-wrap;word-break:break-word;box-shadow:var(--shadow)}
.msg.out .bubble{background:var(--bubble-out);border-color:#cfe8fb;border-radius:12px 4px 12px 12px}
.pic{display:block;max-width:220px;max-height:180px;border-radius:6px;margin:6px 0;cursor:zoom-in;border:1px solid var(--line)}
.emoji{width:24px;height:24px;vertical-align:-6px;margin:0 1px}
.voice{display:block;width:230px;max-width:100%;height:34px;margin:6px 0}
.vwrap{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.vdl{font-size:11px;color:var(--blue);text-decoration:none;border:1px solid var(--line);border-radius:5px;padding:3px 7px}
.vdl:hover{border-color:var(--blue)}
.time{font-size:11px;color:var(--muted);margin-top:4px}
.msg.out .time{text-align:right}
.empty{color:var(--muted);text-align:center;margin-top:120px;font-size:14px;line-height:1.8}
.back{display:none}
.fwd{border:1px solid var(--line);border-radius:8px;margin:6px 0;background:#f8fbfe;overflow:hidden}
.fwd summary{cursor:pointer;padding:8px 11px;font-size:13px;color:var(--blue);font-weight:600;list-style:none;user-select:none}
.fwd summary::-webkit-details-marker{display:none}
.fwd summary:before{content:'▸ ';font-size:12px}
.fwd[open] summary:before{content:'▾ '}
.fwd .fwdbody{padding:2px 12px 10px;border-top:1px solid var(--line);font-size:13px;line-height:1.65;white-space:pre-wrap;word-break:break-word}
@media(max-width:760px){.sidebar{width:100%;position:absolute;z-index:2}.main{position:absolute;inset:0;transform:translateX(100%);background:var(--bg);transition:.2s}.app.show .main{transform:none}.app.show .back{display:block}.msgarea{padding:14px}.bubble{max-width:88%}}
</style>
</head>
<body>
<script type="application/json" id="payload-data">__DATA__</script>
<script type="application/json" id="payload-media">__MEDIA__</script>
<div class="app" id="app">
  <aside class="sidebar">
    <div class="brand"><h1>QQ 聊天记录归档</h1><p id="summary"></p><p class="sponsor">本工具由 <a href="https://afdian.com/a/wagesperks" target="_blank" rel="noopener">爱发电 · wagesperks</a> 提供，喜欢请支持作者</p></div>
    <div class="filters">
      <input class="search" id="filter" placeholder="搜索会话名称…">
      <div class="seg"><button data-k="all" class="on">全部</button><button data-k="group">群聊</button><button data-k="c2c">私聊</button></div>
      <div class="row"><input class="date" id="from" type="date" title="起始日期"><input class="date" id="to" type="date" title="结束日期"></div>
      <div class="mini"><button id="all">全选</button><button id="none">全不选</button><button id="groups">只选群聊</button><button id="clearpick">清空节选</button></div>
      <button class="export" id="export">导出勾选内容（HTML）</button>
      <div class="tip">先勾选会话，再进会话逐条勾选要节选的消息；有勾选时只导出这些消息，没勾选则导出整个会话。时间范围同时作用于预览和导出。</div>
    </div>
    <div class="list" id="list"></div>
  </aside>
  <section class="main">
    <div class="top"><button class="back" id="back">←</button><h2 id="title">选择一个会话</h2><span class="tag" id="tag"></span></div>
    <div class="toolbar"><span>批量节选：</span><button data-n="all">全选本会话</button><button data-n="0">全不选</button><button data-n="100">前100条</button><button data-n="500">前500条</button><button data-n="2000">前2000条</button><input id="batchn" type="number" min="1" placeholder="条数"><button id="batchgo">选前 N 条</button><span style="color:#d0d7e0">|</span><span>从起点：</span><input id="anchorn" type="number" min="1" placeholder="N"><button id="anchorN">选 N 条</button><button id="anchorEnd">到末尾</button><span id="batchinfo"></span></div>
    <div class="msgarea" id="msgs"><div class="empty">从左侧勾选会话并点击预览<br>确认无误后点「导出勾选内容」</div></div>
  </section>
</div>
<script>
const MEDIA = JSON.parse(document.getElementById('payload-media').textContent);
const msrc = k => (k && k.slice(0,2)==='__') ? (MEDIA[k]||k) : k;
const DATA = JSON.parse(document.getElementById('payload-data').textContent);
let current=-1, kind='all';
const sel=new Set(DATA.map((c,i)=>c.kind==='group'?i:-1).filter(i=>i>=0));
const picked={};
const anchor={};
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const total=DATA.reduce((a,c)=>a+c.count,0);
$('summary').textContent=DATA.length+' 个会话 · '+total+' 条消息';
function mediaOne(x){
  const s=msrc(x.src);
  return x.t==='img'
    ? '<img class="pic" src="'+s+'" alt="'+esc(x.name)+'" onclick="window.open(this.src)">'
    : x.t==='voice'
    ? '<span class="vwrap"><audio class="voice" controls preload="none" src="'+s+'"></audio><a class="vdl" href="'+s+'" download="语音.mp3">下载</a></span>'
    : '<img class="emoji" src="'+s+'" alt="'+esc(x.name)+'" title="'+esc(x.name)+'">';
}
function mediaHtml(m){ return (m[3]||[]).filter(x=>!x.k).map(mediaOne).join(''); }
function inlineBody(m){
  const list=m[3]||[];
  return esc(m[2]).replace(/⟦M(\d+)⟧/g,(s,n)=>{const x=list[Number(n)];return x?mediaOne(x):'';});
}
function bodyHtml(m){
  const raw=m[2]||'';
  if(raw.indexOf('[聊天记录]')===0){
    const NL=String.fromCharCode(10);
    const head=raw.split(NL)[0];
    const count=raw.split(NL).length-1;
    const label=(count>0?head+'（'+count+'条，点击展开）':head+'（点击展开）');
    return '<details class="fwd"><summary>'+esc(label)+'</summary><div class="fwdbody">'+inlineBody(m)+'</div></details>';
  }
  return inlineBody(m);
}
function inRange(ts){const d=ts.slice(0,10),f=$('from').value,t=$('to').value;return (!f||d>=f)&&(!t||d<=t);}
function filtered(c){return c.msgs.filter(m=>inRange(m[0]));}
function renderList(){
  const q=$('filter').value.toLowerCase();
  $('list').innerHTML='';
  DATA.forEach((c,i)=>{
    if(kind!=='all'&&c.kind!==kind)return;
    if(q&&!c.name.toLowerCase().includes(q))return;
    const n=filtered(c).length;
    const pk=picked[i]?picked[i].size:0;
    const d=document.createElement('div');
    d.className='item'+(c.kind==='group'?' group':'')+(i===current?' active':'')+(sel.has(i)?'':' off');
    d.innerHTML='<input type="checkbox" '+(sel.has(i)?'checked':'')+'><div class="avatar">'+esc(c.name.slice(0,1))+'</div><div class="meta"><div class="nm">'+esc(c.name)+'</div><div class="sub">'+(c.kind==='group'?'群聊':'私聊')+' · 时间范围内 '+n+' 条'+(pk?' · 节选 '+pk+' 条':'')+'</div></div><div class="cnt">'+c.count+'</div>';
    d.querySelector('input').onclick=e=>{e.stopPropagation();e.target.checked?sel.add(i):sel.delete(i);renderList();};
    d.onclick=()=>openChat(i);
    $('list').appendChild(d);
  });
}
function openChat(i){
  current=i;renderList();
  const c=DATA[i], ms=filtered(c);
  $('title').textContent=c.name;
  $('tag').textContent=(c.kind==='group'?'群聊':'私聊')+' · '+ms.length+' 条';
  if(!picked[i])picked[i]=new Set();
  $('batchinfo').textContent='已节选 '+picked[i].size+' 条'+(anchor[i]!==undefined?' · 起点已设':'');
  let html='',lastDay='';
  ms.forEach(m=>{
    const day=m[0].slice(0,10);
    if(day!==lastDay){html+='<div class="day">'+esc(day)+'</div>';lastDay=day;}
    const out=m[1]==='我';
    const oi=c.msgs.indexOf(m);
    html+='<div class="msg'+(out?' out':'')+(anchor[i]===oi?' anchor':'')+'"><input type="checkbox" class="msgPick" data-m="'+oi+'" '+(picked[i].has(oi)?'checked':'')+' title="勾选后只导出这条"><button class="anchorBtn" data-m="'+oi+'">起点</button><div class="who">'+esc(m[1].slice(0,1))+'</div><div class="content">'+
      (out?'':'<div class="sender">'+esc(m[1])+'</div>')+
      '<div class="bubble">'+bodyHtml(m)+mediaHtml(m)+'</div><div class="time">'+esc(m[0].slice(11))+'</div></div></div>';
  });
  $('msgs').innerHTML=html||'<div class="empty">该时间范围内没有消息</div>';
  $('msgs').querySelectorAll('.msgPick').forEach(el=>{el.onclick=()=>{const mi=Number(el.dataset.m);el.checked?picked[i].add(mi):picked[i].delete(mi);renderList();};});
  $('msgs').querySelectorAll('.anchorBtn').forEach(el=>{el.onclick=()=>{anchor[i]=Number(el.dataset.m);openChat(i);};});
  $('msgs').scrollTop=$('msgs').scrollHeight;
  $('app').classList.add('show');
}
function buildExport(){
  const pickedConvs=[];
  DATA.forEach((c,i)=>{
    if(!sel.has(i))return;
    let ms=filtered(c);
    if(picked[i]&&picked[i].size)ms=ms.filter(m=>picked[i].has(c.msgs.indexOf(m)));
    if(ms.length)pickedConvs.push({name:c.name,kind:c.kind,peer:c.peer,count:ms.length,msgs:ms});
  });
  const used=new Set();
  pickedConvs.forEach(c=>c.msgs.forEach(m=>(m[3]||[]).forEach(x=>{if(x.src&&x.src.slice(0,2)==='__')used.add(x.src);})));
  const smallMedia={};used.forEach(k=>{if(MEDIA[k])smallMedia[k]=MEDIA[k];});
  const doc=document.cloneNode(true);
  const escJson=s=>s.replace(/</g,'\\u003c');
  doc.getElementById('payload-data').textContent=escJson(JSON.stringify(pickedConvs));
  doc.getElementById('payload-media').textContent=escJson(JSON.stringify(smallMedia));
  doc.getElementById('msgs').innerHTML='<div class="empty">从左侧勾选会话并点击预览<br>确认无误后点「导出勾选内容」</div>';
  doc.getElementById('title').textContent='选择一个会话';
  doc.getElementById('tag').textContent='';
  doc.getElementById('from').value=$('from').value;
  doc.getElementById('to').value=$('to').value;
  doc.getElementById('summary').textContent=pickedConvs.length+' 个会话 · '+pickedConvs.reduce((a,c)=>a+c.count,0)+' 条消息（导出）';
  return '<!DOCTYPE html>'+String.fromCharCode(10)+doc.documentElement.outerHTML;
}
$('filter').oninput=renderList;
$('from').onchange=renderList;
$('to').onchange=renderList;
document.querySelectorAll('.seg button').forEach(b=>b.onclick=()=>{kind=b.dataset.k;document.querySelectorAll('.seg button').forEach(x=>x.classList.toggle('on',x===b));renderList();});
$('all').onclick=()=>{DATA.forEach((c,i)=>{if(kind==='all'||c.kind===kind)sel.add(i);});renderList();};
$('none').onclick=()=>{sel.clear();renderList();};
$('groups').onclick=()=>{sel.clear();DATA.forEach((c,i)=>{if(c.kind==='group')sel.add(i);});renderList();};
$('clearpick').onclick=()=>{Object.keys(picked).forEach(k=>delete picked[k]);renderList();if(current>=0)openChat(current);};
function batchSelect(n){
  if(current<0)return;
  const c=DATA[current], ms=filtered(c);
  if(!picked[current])picked[current]=new Set();
  picked[current].clear();
  const take=n==='all'?ms.length:Math.min(Number(n)||0,ms.length);
  for(let j=0;j<take;j++)picked[current].add(c.msgs.indexOf(ms[j]));
  renderList();openChat(current);
}
document.querySelectorAll('.toolbar button[data-n]').forEach(b=>b.onclick=()=>batchSelect(b.dataset.n==='all'?'all':Number(b.dataset.n)));
$('batchgo').onclick=()=>batchSelect(Number($('batchn').value));
function batchFrom(n){
  if(current<0)return;
  if(anchor[current]===undefined){alert('请先点一条消息设为起点');return;}
  const c=DATA[current], ms=filtered(c);
  let pos=ms.findIndex(m=>c.msgs.indexOf(m)===anchor[current]);
  if(pos<0){alert('起点不在当前时间范围内');return;}
  if(!picked[current])picked[current]=new Set();
  picked[current].clear();
  const end=n==='end'?ms.length:Math.min(pos+(Number(n)||0),ms.length);
  for(let j=pos;j<end;j++)picked[current].add(c.msgs.indexOf(ms[j]));
  renderList();openChat(current);
}
$('anchorN').onclick=()=>batchFrom(Number($('anchorn').value));
$('anchorEnd').onclick=()=>batchFrom('end');
$('back').onclick=()=>$('app').classList.remove('show');
$('export').onclick=()=>{
  const blob=new Blob([buildExport()],{type:'text/html;charset=utf-8'});
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download='QQ聊天记录_筛选导出.html';a.click();URL.revokeObjectURL(a.href);
};
renderList();
</script>
</body>
</html>'''


def gen_html(convs, path):
    pool = {}
    plist = {}
    counter = [0]

    def intern(uri):
        if uri in pool:
            return pool[uri]
        key = '__M%d__' % counter[0]
        counter[0] += 1
        pool[uri] = key
        plist[key] = uri
        return key

    for c in convs:
        for m in c['msgs']:
            for x in (m[3] or []):
                if x.get('src', '').startswith('data:'):
                    x['src'] = intern(x['src'])
    data = json.dumps(convs, ensure_ascii=False).replace('<', '\\u003c')
    media_js = json.dumps(plist, ensure_ascii=False).replace('<', '\\u003c')
    html = HTML_TEMPLATE.replace('__DATA__', data).replace('__MEDIA__', media_js)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(html)
    return os.path.getsize(path)


# ----------------------------------------------------------------------------
# 9. 主流程
# ----------------------------------------------------------------------------
def ask(prompt, default=''):
    try:
        s = input(prompt).strip()
    except EOFError:
        s = ''
    return s or default


def select_scope(convs):
    say()
    say('请选择导出范围：')
    say('  1) 全部会话（推荐）')
    say('  2) 只导出指定会话（下面会列出编号）')
    say('  3) 只导出群聊')
    say('  4) 只导出私聊')
    choice = ask('请输入 1/2/3/4 [1]: ', '1')
    if choice == '1':
        return convs, '全部会话'
    if choice in ('3', '4'):
        want = 'group' if choice == '3' else 'c2c'
        return [c for c in convs if c['kind'] == want], ('仅群聊' if want == 'group' else '仅私聊')
    if choice == '2':
        say()
        for i, c in enumerate(convs):
            say('  [%3d] %-30s %s %5d 条' % (i, c['name'][:30],
                                             '群聊' if c['kind'] == 'group' else '私聊', c['count']))
        raw = ask('输入会话编号（逗号分隔，如 0,3,7）: ')
        idx = set()
        for part in re.split(r'[,\s，]+', raw):
            if part.isdigit() and int(part) < len(convs):
                idx.add(int(part))
        if not idx:
            say('没有选中任何会话，按全部导出处理。')
            return convs, '全部会话'
        return [convs[i] for i in sorted(idx)], '指定 %d 个会话' % len(idx)
    return convs, '全部会话'


def main():
    say('=' * 56)
    say(' QQ 聊天记录导出工具  (本地处理，不联网、不上传)')
    say(' 支持作者：https://afdian.com/a/wagesperks')
    say('=' * 56)
    say()

    if not is_admin():
        say('【提示】当前不是管理员权限。多数情况下可以正常读取同一用户的 QQ 进程内存；')
        say('如果后面提示密钥提取失败，请关闭窗口后右键本程序 →「以管理员身份运行」再试。')
        say()

    accounts = find_qq_accounts()
    if not accounts:
        say('没有找到 QQ 数据目录。请确认：')
        say('  1. 已安装并登录过电脑版 QQ（NTQQ）')
        say('  2. 数据目录通常在：文档\\Tencent Files\\<QQ号>\\nt_qq')
        say()
        ask('按回车退出…')
        return 1

    if len(accounts) == 1:
        ntqq, name, ntdb, ntdata = accounts[0]
        say('找到 QQ 账号：%s' % name)
    else:
        say('找到多个 QQ 账号：')
        for i, (ntqq, name, _ntdb, _ntdata) in enumerate(accounts):
            say('  [%d] %s' % (i, name))
        sel = ask('请选择账号编号 [0]: ', '0')
        ntqq, name, ntdb, ntdata = accounts[int(sel) if sel.isdigit() and int(sel) < len(accounts) else 0]

    say()
    say('【重要】更早的聊天记录可能还没同步到本机。')
    say('如果要导出完整历史，请先到 QQ 里把需要的会话往上翻到底，')
    say('让 QQ 把云端/迁移的旧消息加载到本机，再回到这里继续。')
    say()
    ask('加载完成后按回车继续（不需要更多历史可直接回车）…')

    try:
        def progress(msg):
            say('  · ' + msg)

        say()
        say('[1/4] 从 QQ 进程内存提取数据库密钥…')
        key = find_key(ntdb, progress)
        if not key:
            say('密钥提取失败。请确认 QQ 正在运行且已登录，然后重试。')
            ask('按回车退出…')
            return 1
        say('  密钥已找到。')

        say()
        say('[2/4] 解密本机数据库…')
        work = tempfile.mkdtemp(prefix='qqexport-')
        try:
            done = decrypt_dbs(ntdb, key, work)
            say('  已解密：%s' % '、'.join(done))
            if 'nt_msg.db' not in done:
                say('解密消息库失败。')
                ask('按回车退出…')
                return 1

            say()
            say('[3/4] 解析消息与媒体（图片/语音/表情较多时会慢一些）…')
            say('  可选：完整模式包含内嵌图片/语音/表情，文件较大；')
            say('        纯文字模式速度快、文件小。')
            mode = ask('  输入 F=完整 / T=纯文字 [F]: ', 'F').upper()
            with_media = (mode != 'T')
            media = MediaStore(ntdata, with_media=with_media)
            if with_media:
                progress('正在索引媒体文件…')
            convs = build_convs(os.path.join(work, 'nt_msg.db'), work, media, progress)

            if not convs:
                say('没有解析出任何消息。')
                ask('按回车退出…')
                return 1

            selected, scope_name = select_scope(convs)

            say()
            say('[4/4] 生成 HTML…')
            stamp = datetime.now().strftime('%Y%m%d_%H%M')
            outpath = os.path.join(out_dir(), 'QQ聊天记录_%s_%s.html' % (name, stamp))
            size = gen_html(selected, outpath)
            say('  完成：%s' % outpath)
            say('  大小：%.1f MB' % (size / 1024 / 1024))
            say('  范围：%s；会话 %d 个；消息 %d 条' % (
                scope_name, len(selected), sum(c['count'] for c in selected)))
            if with_media:
                say('  媒体：图片 %d / 表情 %d / 语音 %d' % (
                    media.counts['img'], media.counts['emoji'], media.counts['voice']))

            say()
            say('正在打开结果文件…')
            try:
                os.startfile(outpath)
            except Exception:
                pass
        finally:
            shutil.rmtree(work, ignore_errors=True)

        say()
        say('全部完成。可以把生成的 HTML 发给别人，用浏览器直接打开。')
        say('如果本工具有帮到你，欢迎支持作者：https://afdian.com/a/wagesperks')
        ask('按回车退出…')
        return 0
    except Exception as e:
        say()
        say('出错了：%s' % e)
        ask('按回车退出…')
        return 1


if __name__ == '__main__':
    sys.exit(main())
