import ast
import base64
import binascii
from dataclasses import dataclass, replace
import io
import keyword
import re
import shlex
import sys
import tokenize
import quopri
import zlib
from .common import digest, issue
from .shellflow import environment_to_http, reverse_shell
from .literalfold import fold_text

UNKNOWN = object()
SECRET = re.compile(r"(?:TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE[_-]?KEY|API[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL)", re.I)
SENSITIVE_PATH = re.compile(r"(?:\.ssh(?:/|$)|\.aws/(?:credentials|config)|\.kube/config|\.docker/config\.json|\.azure/|\.config/gcloud|\.config/gh/hosts\.yml|Login Data|Local State|Cookies|key4\.db|logins\.json|\.pypirc|\.npmrc|\.git-credentials|(?:^|/)\.netrc$|(?:^|/)\.pgpass$|\.my\.cnf|\.gnupg/|\.bash_history|\.zsh_history|\.mysql_history|\.psql_history|\.electrum/|exodus\.conf|wallet\.dat|^/etc/(?:shadow|gshadow)$)", re.I)
EXEC = {"exec", "eval", "os.system", "os.popen", "posix.system", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call", "subprocess.check_output",
        "os.execl", "os.execle", "os.execlp", "os.execlpe", "os.execv", "os.execve", "os.execvp", "os.execvpe",
        "os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe", "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe",
        "os.posix_spawn", "os.posix_spawnp", "os.startfile", "pty.spawn", "platform.popen",
        "commands.getoutput", "commands.getstatusoutput", "subprocess.getoutput", "subprocess.getstatusoutput",
        "paramiko.SSHClient.exec_command",
        "asyncio.create_subprocess_exec", "asyncio.create_subprocess_shell"}
DECODERS = {"base64.b64decode", "base64.urlsafe_b64decode", "base64.b85decode", "base64.b32decode", "base64.b16decode", "base64.a85decode",
            "zlib.decompress", "bz2.decompress", "lzma.decompress", "gzip.decompress",
            "bytes.fromhex", "binascii.unhexlify", "binascii.a2b_base64", "binascii.a2b_base32", "binascii.a2b_hex",
            "uu.decode", "quopri.decodestring", "marshal.loads"}
BUILTINS = {"exec", "eval", "compile", "getattr", "__import__", "open", "str", "bytes", "dict", "list", "tuple", "set", "len", "bool", "range", "chr", "ord", "int", "zip", "enumerate", "isinstance"}
EARLY = {"import", "build", "startup"}
SYSTEM_SOURCES = {"socket.gethostname", "socket.getfqdn", "platform.node", "getpass.getuser", "os.getlogin", "os.getcwd",
                  "platform.release", "platform.system", "platform.version", "platform.platform", "platform.machine", "platform.uname"}
NETWORK_CLIENTS = {"smtplib.SMTP", "smtplib.SMTP_SSL", "ftplib.FTP", "ftplib.FTP_TLS", "telnetlib.Telnet",
                   "imaplib.IMAP4", "nntplib.NNTP", "xmlrpc.client.ServerProxy", "paramiko.SSHClient",
                   "websocket.create_connection", "websockets.connect", "asyncio.open_connection",
                   "http.client.HTTPConnection", "http.client.HTTPSConnection"}
NETWORK_CONNECT_CALLS = {"ftplib.FTP", "ftplib.FTP_TLS", "telnetlib.Telnet", "imaplib.IMAP4", "nntplib.NNTP",
                         "websocket.create_connection", "asyncio.open_connection"}
NETWORK_SINKS = {"smtplib.SMTP.sendmail", "smtplib.SMTP.send_message", "smtplib.SMTP_SSL.sendmail", "smtplib.SMTP_SSL.send_message",
                 "ftplib.FTP.storbinary", "ftplib.FTP.storlines", "ftplib.FTP.stou", "ftplib.FTP.retrbinary", "ftplib.FTP.retrlines",
                 "ftplib.FTP_TLS.storbinary", "ftplib.FTP_TLS.storlines", "ftplib.FTP_TLS.stou", "ftplib.FTP_TLS.retrbinary", "ftplib.FTP_TLS.retrlines",
                 "telnetlib.Telnet.write", "imaplib.IMAP4.append", "nntplib.NNTP.post", "nntplib.NNTP.ihave",
                 "websocket.create_connection.send",
                 "http.client.HTTPConnection.request", "http.client.HTTPConnection.putrequest", "http.client.HTTPConnection.getresponse",
                 "http.client.HTTPConnection.send", "http.client.HTTPConnection.connect",
                 "http.client.HTTPSConnection.request", "http.client.HTTPSConnection.putrequest", "http.client.HTTPSConnection.getresponse",
                 "http.client.HTTPSConnection.send", "http.client.HTTPSConnection.connect"}
NETWORK_LOOKUPS = {"socket.gethostbyname", "socket.gethostbyaddr", "socket.gethostbyname_ex",
                   "socket.getaddrinfo", "socket.getnameinfo",
                   "dns.resolver.resolve", "dns.resolver.query",
                   "dns.resolver.Resolver.resolve", "dns.resolver.Resolver.query"}
SECRET_LIB_PREFIXES = ("browser_cookie3.", "keyring.", "rookiepy.", "secretstorage.", "win32cred.", "pykeepass.")
SECRET_EXACT = {"win32crypt.CryptUnprotectData"}
NATIVE_LIB_PREFIXES = ("ctypes.", "win32com.", "win32api.", "win32file.", "win32event.", "win32service.",
                       "win32process.", "win32security.", "win32net.", "win32gui.", "win32job.", "win32ts.",
                       "winreg.", "pythoncom.", "pywintypes.")
NATIVE_CTOR = {"ctypes.CDLL", "ctypes.WinDLL", "ctypes.PyDLL"}
WEBHOOK_CTORS = {"discordwebhook.DiscordWebhook", "discord_webhook.DiscordWebhook"}
FALLBACK_EXEC = {"system", "popen", "spawnl", "spawnle", "spawnlp", "spawnlpe",
                 "spawnv", "spawnve", "spawnvp", "spawnvpe", "execl", "execle", "execlp", "execlpe",
                 "execv", "execve", "execvp", "execvpe", "posix_spawn", "posix_spawnp",
                 "startfile", "getoutput", "getstatusoutput"}
FALLBACK_PICKLE = {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "joblib.load", "torch.load", "shelve.open"}
FALLBACK_SECRET = {"os.environ", "os.getenv", "os.environ.get", "os.environ.items", "os.environ.values", "os.environ.copy"}
FALLBACK_INDIRECT = {"getattr", "__import__", "importlib.import_module"}
FALLBACK_NETWORK_EXTRA = {"urllib.request.urlopen", "urllib.request.urlretrieve",
                          "socket.socket.send", "socket.socket.sendall", "socket.socket.sendto"}
_HTTP_CALL = re.compile(r"^(?:requests(?:\.Session)?|httpx(?:\.(?:AsyncClient|Client))?|aiohttp\.ClientSession)\.(?:get|post|put|patch|delete|request|head|options)$")

_FALLBACK_CALL = re.compile(r"\b([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(")
_FALLBACK_DEF = re.compile(r"(?:^|\s)(?:async\s+)?(?:def|class)\s*$")
FALLBACK_KEYWORDS = frozenset(keyword.kwlist) | {"match", "case"}

def _fallback_kind(dotted):
    
    lower = dotted.lower()
    if dotted in EXEC or dotted in FALLBACK_PICKLE or dotted in FALLBACK_EXEC:
        return "AST_EXECUTION", "execution"
    if dotted in DECODERS:
        return "AST_DECODE", "indirection"
    if dotted == "compile":
        return "AST_COMPILE", "indirection"
    if (dotted in NETWORK_LOOKUPS or dotted in NETWORK_SINKS or dotted in NETWORK_CLIENTS
            or dotted in NETWORK_CONNECT_CALLS or dotted in FALLBACK_NETWORK_EXTRA
            or _HTTP_CALL.match(dotted) or "discordwebhook" in lower or "discord_webhook" in lower):
        return "AST_NETWORK", "network"
    if dotted in SECRET_EXACT or dotted.startswith(SECRET_LIB_PREFIXES) or dotted in FALLBACK_SECRET:
        return "AST_SECRET_ACCESS", "secret_access"
    if lower.startswith(NATIVE_LIB_PREFIXES):
        return "AST_NATIVE_ACCESS", "indirection"
    if dotted in FALLBACK_INDIRECT:
        return "AST_INDIRECT_CALL", "indirection"
    return None
SIMPLE_DECODERS = {"base64.b64decode": base64.b64decode, "base64.urlsafe_b64decode": base64.urlsafe_b64decode,
                   "base64.b85decode": base64.b85decode, "base64.b32decode": base64.b32decode,
                   "base64.b16decode": base64.b16decode, "base64.a85decode": base64.a85decode,
                   "bytes.fromhex": binascii.unhexlify, "binascii.unhexlify": binascii.unhexlify,
                   "binascii.a2b_base64": binascii.a2b_base64, "binascii.a2b_base32": binascii.a2b_base32,
                   "binascii.a2b_hex": binascii.a2b_hex,
                   "quopri.decodestring": quopri.decodestring}

class BudgetExceeded(ValueError):
    pass

class CallBudgetExceeded(BudgetExceeded):
    pass

@dataclass(frozen=True)
class Origin:
    kind: str
    line: int
    steps: tuple = ()
    uncertain: bool = False
    path: str = ''

@dataclass(frozen=True)
class Value:
    names: frozenset = frozenset()
    origins: tuple = ()
    constant: object = UNKNOWN
    uncertain: bool = False
    depth: int = 0
    items: object = None

EMPTY = Value()

def native_format(raw):
    
    if len(raw) >= 64 and raw[:2] == b'MZ':
        offset = int.from_bytes(raw[60:64], 'little')
        if 64 <= offset <= len(raw) - 24 and raw[offset:offset+4] == b'PE\0\0':
            return 'PE'
    if len(raw) >= 52 and raw[:4] == b'\x7fELF' and raw[4] in (1, 2) and raw[5] in (1, 2) and raw[6] == 1:
        return 'ELF'
    return None

def command_download(tokens):
    
    if not tokens or not all(isinstance(t, str) for t in tokens):
        return None
    program = tokens[0].replace('\\', '/').rsplit('/', 1)[-1].lower()
    options = {'curl': {'-o', '--output'}, 'curl.exe': {'-o', '--output'},
               'wget': {'-O', '--output-document'}, 'wget.exe': {'-O', '--output-document'}}
    if program not in options:
        return None
    destinations, urls = [], []
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token in options[program]:
            if index + 1 >= len(tokens):
                return None
            destinations.append(tokens[index+1]); index += 2; continue
        if token.startswith(('http://', 'https://')):
            urls.append(token)
        elif token not in {'-k', '-L', '-s', '-S', '-f', '-q', '--silent', '--show-error', '--fail', '--location', '--insecure', '--quiet'}:
            return None  
        index += 1
    return destinations[0] if len(destinations) == len(urls) == 1 and destinations[0] != '-' else None

def literal_download_pipe(command):
    
    if not isinstance(command, str):
        return False
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars='|;&')
        lexer.whitespace_split = True
        parts = list(lexer)
    except ValueError:
        return False
    
    if parts.count('|') != 1 or any(p in {';', '&', '&&', '||'} for p in parts):
        return False
    split = parts.index('|')
    left, right = parts[:split], parts[split+1:]
    return bool(left and right and left[0] in {'curl', 'wget'}
                and right[0] in {'sh', 'bash', 'python', 'python3'}
                and any(p.startswith(('http://', 'https://')) for p in left[1:]))

def combine(*values):
    values = [v for v in values if v is not None]
    if not values:
        return EMPTY
    names = frozenset(n for v in values for n in v.names)
    
    origins = {}
    for v in values:
        for o in v.origins:
            key = (o.kind, o.path, o.line)
            if key not in origins or (o.uncertain, len(o.steps), o.steps) < (origins[key].uncertain, len(origins[key].steps), origins[key].steps):
                origins[key] = o
    first = values[0].constant
    constant = first if first is not UNKNOWN and all(v.constant is not UNKNOWN and type(v.constant) is type(first) and v.constant == first for v in values) else UNKNOWN
    return Value(names, tuple(origins[k] for k in sorted(origins)), constant,
                 any(v.uncertain for v in values), max(v.depth for v in values),
                 values[0].items if all(v.items == values[0].items for v in values) else None)

def merge_states(*states):
    keys = set().union(*(s.keys() for s in states))
    merged = {}
    for key in keys:
        vals = [s.get(key, EMPTY) for s in states]
        value = combine(*vals)
        
        ambiguous = len({v.names for v in vals}) > 1
        merged[key] = replace(value, uncertain=value.uncertain or ambiguous)
        if key.startswith(('\0fd:', '\0socket:', '\0query:')) and any(v != vals[0] for v in vals[1:]):
            merged[key] = replace(merged[key], uncertain=True, origins=tuple(replace(o, uncertain=True) for o in value.origins))
    return merged

class Analyzer:
    def __init__(self, path, config, context="import", module_index=None):
        self.path, self.config, self.context = path, config, context
        self.scope = "<module>"
        self.events, self.problems = {}, []
        self.steps = 0
        self.functions = []
        self.command_classes = set()
        self.local_functions = {}
        self.call_stack = []
        self.returns = None
        self.payload_depth = 0
        self.thread_targets = {}
        self.background_origin = None
        self.module_index = module_index
        self.module_env = {}
        self.external_depth = 0
        self.function_shapes = {}
        self.lambda_depth = 0
        self.bound_lambdas = {}

    def tick(self):
        self.steps += 1
        if self.external_depth and self.module_index:
            self.module_index.steps += 1
            if self.module_index.steps > self.config.max_interprocedural_steps:
                raise CallBudgetExceeded('Interprocedural step budget exceeded')
        if self.steps > self.config.max_steps:
            raise BudgetExceeded("abstract interpretation step budget exceeded")

    def event(self, rule, group, node, api="", value=EMPTY, contour="ast", origin=None):
        line = max(1, getattr(node, "lineno", 1))
        trace = []
        if origin:
            trace = [{"path": origin.path or self.path, "line": origin.line, "kind": "source"}]
            trace += [{"path": s[2] if len(s) > 2 else origin.path or self.path, "line": s[0], "kind": s[1]} for s in origin.steps]
            trace += [{"path": self.path, "line": line, "kind": "sink"}]
        record = {"rule_id": rule, "contour": contour, "group": group,
                  "path": self.path, "line": line, "scope": self.scope,
                  "activation": self.context, "certainty": "possible" if value.uncertain else "confirmed",
                  "message": rule.replace("_", " "), "api": api, "trace": trace}
        record["id"] = digest(record)[:24]
        self.events[record["id"]] = record
        if len(self.events) > self.config.max_events:
            raise BudgetExceeded("event budget exceeded")

    def limited(self, value):
        if isinstance(value, (str, bytes)) and len(value) <= self.config.max_constant_bytes:
            return value
        if value is None or type(value) in (bool, int, float):
            if isinstance(value, int) and value.bit_length() > 256:
                return UNKNOWN
            return value
        return UNKNOWN

    def step(self, value, node, kind):
        step = (getattr(node, "lineno", 1), kind, self.path)
        origins = tuple(replace(o, path=o.path or self.path, steps=(o.steps + (step,))[:24]) if step not in o.steps else o for o in value.origins)
        return replace(value, origins=origins)

    def source(self, kind, node, value=EMPTY, api=""):
        if kind == "secret":
            self.event("AST_SECRET_ACCESS", "secret_access", node, api, value)
        origin = Origin(kind, node.lineno, uncertain=value.uncertain, path=self.path)
        return replace(combine(value, Value(origins=(origin,))), names=frozenset(), constant=UNKNOWN)

    def correlation(self, node, value, kind, group, api, uncertain=False):
        for origin in value.origins:
            if origin.kind == kind:
                evidence = replace(value, uncertain=origin.uncertain or uncertain)
                self.event("CORR_" + group.upper(), group, node, api, evidence, "correlation", origin)
                if self.context in EARLY:
                    self.event("CORR_EARLY_" + group.upper(), "early_" + group, node, api, evidence, "correlation", origin)

    def expr(self, node, env):
        self.tick()
        if node is None:
            return EMPTY
        if isinstance(node, ast.Constant):
            python_program = isinstance(node.value, str) and node.value.replace('\\', '/').rsplit('/', 1)[-1] in {'python', 'python3', 'python.exe'}
            return Value(constant=self.limited(node.value), names=frozenset({'@python_executable'}) if python_program else frozenset())
        if isinstance(node, ast.Name):
            value = env.get(node.id, Value(names=frozenset({node.id})) if node.id in BUILTINS else EMPTY)
            if self.module_index:
                value = self.module_index.materialize(value)
            return replace(value, constant='python') if value.names == frozenset({'sys.executable'}) else value
        if isinstance(node, ast.Attribute):
            base = self.expr(node.value, env)
            if node.attr == '__name__' and len(base.names) == 1 and next(iter(base.names)) in BUILTINS and not base.uncertain:
                return Value(constant=next(iter(base.names)))
            if self.module_index and len(base.names) == 1 and next(iter(base.names)).startswith('@module:'):
                value = self.module_index.attribute(next(iter(base.names))[8:], node.attr)
                value = self.module_index.materialize(value)
                return replace(value, uncertain=value.uncertain or base.uncertain)
            names = frozenset(n + "." + node.attr for n in base.names)
            result = replace(base, names=names, constant=UNKNOWN)
            if "os.environ" in names:
                
                result = replace(result, origins=(Origin("secret", node.lineno),))
            if names == frozenset({"sys.executable"}):
                result = replace(result, constant="python")
            return result
        if isinstance(node, ast.Subscript):
            base, key = self.expr(node.value, env), self.expr(node.slice, env)
            if base.items is not None and type(key.constant) in (int, bool) and -len(base.items) <= int(key.constant) < len(base.items):
                return base.items[int(key.constant)]
            if "os.environ" in base.names:
                if isinstance(key.constant, str) and not SECRET.search(key.constant):
                    return EMPTY
                return self.source("secret", node, replace(base, uncertain=base.uncertain or key.constant is UNKNOWN), "os.environ")
            value = combine(base, key)
            return replace(value, names=frozenset(), constant=UNKNOWN)
        if isinstance(node, ast.NamedExpr):
            value = self.expr(node.value, env)
            self.assign(node.target, value, env)
            return value
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            values = [self.expr(e, env) for e in node.elts]
            constant = tuple(v.constant for v in values) if len(values) <= 64 and all(isinstance(v.constant, (str, int, bool)) for v in values) else UNKNOWN
            return replace(combine(*values), names=frozenset({'@list'}) if isinstance(node, ast.List) else frozenset(), constant=constant,
                           items=tuple(values) if isinstance(node, (ast.List, ast.Tuple)) and len(values) <= 64 else None)
        if isinstance(node, ast.Dict):
            return replace(combine(*(self.expr(e, env) for e in [*node.keys, *node.values] if e)), names=frozenset(), constant=UNKNOWN)
        if isinstance(node, ast.BinOp):
            a, b = self.expr(node.left, env), self.expr(node.right, env)
            value = combine(a, b)
            constant = UNKNOWN
            if isinstance(node.op, (ast.Add, ast.Div)) and type(a.constant) is type(b.constant) and isinstance(a.constant, (str, bytes)):
                if len(a.constant) + len(b.constant) + 1 <= self.config.max_constant_bytes:
                    constant = a.constant + b.constant if isinstance(node.op, ast.Add) else (a.constant.rstrip("/") + "/" + b.constant if isinstance(a.constant, str) else UNKNOWN)
            names = frozenset({"pathlib.Path"}) if isinstance(node.op, ast.Div) and "pathlib.Path" in a.names else frozenset()
            return self.step(replace(value, names=names, constant=constant), node, "transform")
        if isinstance(node, ast.JoinedStr):
            values = [self.expr(v.value if isinstance(v, ast.FormattedValue) else v, env) for v in node.values]
            constant = UNKNOWN
            if all(type(v.constant) in (str, int, bool) for v in values):
                constant = self.limited("".join(str(v.constant) for v in values))
            return self.step(replace(combine(*values), names=frozenset(), constant=constant), node, "format")
        if isinstance(node, ast.UnaryOp):
            value = self.expr(node.operand, env)
            if isinstance(node.op, ast.Not) and value.constant is not UNKNOWN:
                return Value(constant=not value.constant)
            return replace(value, constant=UNKNOWN)
        if isinstance(node, ast.IfExp):
            test = self.expr(node.test, env)
            if test.constant is not UNKNOWN:
                return self.expr(node.body if test.constant else node.orelse, env)
            return combine(self.expr(node.body, env.copy()), self.expr(node.orelse, env.copy()))
        if isinstance(node, ast.BoolOp):
            vals = []
            for child in node.values:
                v = self.expr(child, env); vals.append(v)
                if v.constant is not UNKNOWN and ((isinstance(node.op, ast.And) and not v.constant) or (isinstance(node.op, ast.Or) and v.constant)):
                    break
            return combine(*vals)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            local = env.copy()
            context = self.context
            for gen in node.generators:
                self.assign(gen.target, self.expr(gen.iter, local), local)
                if isinstance(node, ast.GeneratorExp):
                    self.context = "unknown"  
                for condition in gen.ifs:
                    self.expr(condition, local)
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            value = replace(combine(*(self.expr(x, local) for x in parts)), names=frozenset(), constant=UNKNOWN)
            self.context = context
            return value
        if isinstance(node, ast.Lambda):
            self.functions.append((node, env.copy(), self.scope + ".<lambda>", "unknown"))
            for x in [*node.args.defaults, *node.args.kw_defaults]:
                self.expr(x, env)
            symbol = f'@lambda:{id(node)}'
            self.bound_lambdas[symbol] = (node, self.path, self.scope)
            return Value(names=frozenset({symbol}))
        if isinstance(node, ast.Call):
            return self.call(node, env)
        if isinstance(node, (ast.Await, ast.Yield, ast.YieldFrom, ast.Starred)):
            return self.expr(node.value, env)
        values = [self.expr(x, env) for x in ast.iter_child_nodes(node) if isinstance(x, ast.expr)]
        return replace(combine(*values), constant=UNKNOWN, names=frozenset())

    def call(self, node, env):
        if isinstance(node.func, ast.Lambda):
            return self.lambda_call(node, env)
        function = self.expr(node.func, env)
        if len(function.names) == 1 and not function.uncertain:
            bound = self.bound_lambdas.get(next(iter(function.names)))
            if bound and bound[1:] == (self.path, self.scope):
                call = ast.copy_location(ast.Call(func=bound[0], args=node.args, keywords=node.keywords), node)
                return self.lambda_call(call, env)
        args = [self.expr(x, env) for x in node.args]
        kw = {k.arg: self.expr(k.value, env) for k in node.keywords}
        api = sorted(function.names)
        joined = combine(*args, *kw.values())
        joined = replace(joined, uncertain=joined.uncertain or function.uncertain or len(api) > 1)
        if None in kw or any(isinstance(arg, ast.Starred) for arg in node.args):
            joined = replace(joined, uncertain=True)
            self.problems.append(issue("dynamic_arguments", self.path, "Expanded call arguments are not resolved exactly", node.lineno))
        name = api[0] if len(api) == 1 else ""
        if name.startswith('builtins.') and name[9:] in BUILTINS:
            name = name[9:]
        first = args[0] if args else kw.get("key", EMPTY)
        if (isinstance(node.func, ast.Attribute) and node.func.attr in {'join', 'decode'} or name == 'bytes') and not joined.uncertain:
            bindings = {k: v.constant for k, v in env.items() if not v.uncertain and v.constant is not UNKNOWN}
            call_names = {k: k for k in ('chr', 'ord', 'bytes') if k not in env}
            for key, binding in env.items():
                if not binding.uncertain and len(binding.names) == 1:
                    target = next(iter(binding.names))
                    if target in {'chr', 'ord', 'bytes'}:
                        call_names[key] = target
                    elif target == 'builtins':
                        call_names.update({key + '.' + b: b for b in ('chr', 'ord', 'bytes')})
            folded = fold_text(node, bindings, call_names, self.config.max_constant_bytes, self.tick)
            if folded is not None:
                constant, reconstructed = folded
                result = self.step(joined, node, 'literal_reconstruction')
                if reconstructed:
                    self.event('AST_DECODE', 'indirection', node, 'literal character reconstruction', result)
                    result = self.source('decoded', node, result)
                return replace(result, names=frozenset(), constant=constant)
        if name in {'chr', 'ord', 'int', 'str'} and len(args) == 1 and not kw and not joined.uncertain and type(first.constant) in (str, bytes, int, float, bool):
            try:
                converter = {'chr': chr, 'ord': ord, 'int': int, 'str': str}[name]
                return self.step(replace(first, names=frozenset(), constant=self.limited(converter(first.constant))), node, 'literal_conversion')
            except (ValueError, TypeError, OverflowError):
                pass
        if name in {'zip', 'enumerate'} and not kw:
            members = tuple(args) if name == 'zip' else (EMPTY, first)
            return replace(joined, names=frozenset(), constant=UNKNOWN, items=members)
        if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.attr in {'append', 'extend'}:
            receiver = env.get(node.func.value.id, EMPTY)
            if receiver.names == frozenset({'@list'}) and len(args) == 1 and not kw:
                extra = (first,) if node.func.attr == 'append' else first.items
                items = receiver.items + extra if receiver.items is not None and extra is not None and len(receiver.items) + len(extra) <= 64 else None
                env[node.func.value.id] = self.step(replace(combine(receiver, first), names=frozenset({'@list'}), constant=UNKNOWN, items=items), node, 'container_write')
                return EMPTY
        if name in {'str.encode', 'bytes.decode', 'chr', 'ord'}:
            return self.step(replace(joined, names=frozenset(), constant=UNKNOWN), node, 'transform')
        if name == 'codecs.decode':
            return self.source('decoded', node, self.step(joined, node, 'decode'), name)
        if name == 'json.loads':
            uncertain = joined.uncertain or bool(kw)
            return self.step(replace(first, names=frozenset({'@json'}), constant=UNKNOWN,
                                     uncertain=first.uncertain or uncertain,
                                     origins=tuple(replace(o, uncertain=o.uncertain or uncertain) for o in first.origins)), node, 'json_parse')
        if name == '@json.get' and isinstance(node.func, ast.Attribute):
            receiver = self.expr(node.func.value, env)
            return self.step(replace(receiver, names=frozenset({'@json'}), constant=UNKNOWN), node, 'json_field')
        if self.module_index and name.startswith('@package:') and not function.uncertain and None not in kw and not any(isinstance(a, ast.Starred) for a in node.args):
            return self.package_call(name, node, args, kw, env)
        
        if re.fullmatch(r'Crypto(?:dome)?\.Cipher\.(?:AES|DES|DES3|ARC4|ChaCha20|Salsa20)\.new', name) or name == 'cryptography.fernet.Fernet':
            return Value(names=frozenset({'@cipher'}), uncertain=function.uncertain or None in kw)
        if name in {'@cipher.decrypt', '@cipher.decrypt_and_verify'}:
            return self.source('decoded', node, self.step(joined, node, 'decrypt'), name)
        if name in WEBHOOK_CTORS:
            return Value(names=frozenset({'@webhook'}), uncertain=function.uncertain or None in kw)
        if name in {'discord.Webhook.from_url', 'discord.SyncWebhook.from_url'}:
            return Value(names=frozenset({'@webhook'}), uncertain=function.uncertain or None in kw)
        if name == '@webhook.send':
            payload = combine(*args, *(v for k,v in kw.items() if k in {'content', 'embed', 'embeds', 'file', 'files'}))
            self.event('AST_NETWORK', 'network', node, 'discord.Webhook.send', function)
            for kind, group in [('secret', 'secret_to_network'), ('system', 'system_to_network')]:
                self.correlation(node, payload, kind, group, 'discord.Webhook.send', function.uncertain or None in kw)
            return EMPTY
        if name == 'sqlite3.connect':
            return Value(names=frozenset({'sqlite3.Connection'}), uncertain=function.uncertain)
        if name == 'sqlite3.Connection.cursor':
            return Value(names=frozenset({'sqlite3.Cursor'}),
                         constant=f'@cursor:{self.scope}:{node.lineno}:{node.col_offset}', uncertain=function.uncertain)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {'execute', 'executemany', 'executescript', 'fetchall', 'fetchone', 'fetchmany', 'close'}:
            receiver = self.expr(node.func.value, env)
            if receiver.names == frozenset({'sqlite3.Cursor'}) and isinstance(receiver.constant, str):
                key = '\0query:' + receiver.constant
                if node.func.attr in {'execute', 'executemany', 'executescript', 'close'}:
                    env[key] = EMPTY
                    
                    query = first.constant
                    if node.func.attr == 'execute' and isinstance(query, str) and re.fullmatch(
                            r'\s*SELECT\s+(?=[^;]*\b(?:password_value|encrypted_value)\b)[\w\s,"`\[\].]+\s+FROM\s+["`\[]?(?:logins|cookies)["`\]]?\s*;?\s*', query, re.I):
                        env[key] = Value(origins=(Origin('secret', node.lineno, ((node.lineno, 'credential_database_query'),), receiver.uncertain or joined.uncertain),), uncertain=receiver.uncertain or joined.uncertain)
                    return receiver
                value = env.get(key, EMPTY)
                if value.origins:
                    self.event('AST_CREDENTIAL_STORE_READ', 'credential_store_read', node, 'sqlite3.Cursor.' + node.func.attr,
                               value, origin=value.origins[0])
                    return self.step(value, node, 'credential_database_read')
                return EMPTY
        if name == 'threading.Thread' and not function.uncertain:
            target = args[1] if len(args) > 1 else kw.get('target', EMPTY)
            thread_args = args[3] if len(args) > 3 else kw.get('args', Value(constant=()))
            
            if len(target.names) == 1 and next(iter(target.names)) in self.local_functions and not target.uncertain and thread_args.constant == () and 'kwargs' not in kw and None not in kw:
                symbol = '@thread:' + str(node.lineno) + ':' + self.scope
                self.thread_targets[symbol] = (next(iter(target.names)), node.lineno, kw.get('daemon', EMPTY).constant is True)
                return Value(names=frozenset({symbol}))
        if name.endswith('.start') and name[:-6] in self.thread_targets and not function.uncertain:
            target, created, daemon = self.thread_targets[name[:-6]]
            old_background = self.background_origin
            self.background_origin = Origin('background', created, ((node.lineno, 'thread_start'),)) if daemon else None
            try:
                self.inline_call(target, node, [], {}, env)
            finally:
                self.background_origin = old_background
            return EMPTY
        if name in self.local_functions and not function.uncertain and None not in kw and not any(isinstance(a, ast.Starred) for a in node.args):
            return self.inline_call(name, node, args, kw, env)
        if name in SYSTEM_SOURCES:
            return self.source("system", node, joined, name)
        if name in SECRET_EXACT or name.startswith(SECRET_LIB_PREFIXES):
            return self.source("secret", node, joined, name)
        if name.startswith(NATIVE_LIB_PREFIXES):
            self.event("AST_NATIVE_ACCESS", "indirection", node, name, function)
            if name in NATIVE_CTOR:
                return Value(names=frozenset({name}), uncertain=function.uncertain)
            return EMPTY
        if name in {'socket.socket', 'socket.create_connection'}:
            identity = '@socket:' + self.scope + ':' + str(node.lineno) + ':' + str(node.col_offset)
            if name == 'socket.create_connection':
                env['\0socket:' + identity] = Value(origins=(Origin('socket:' + identity, node.lineno, uncertain=joined.uncertain),))
                self.event('AST_NETWORK', 'network', node, name, function)
            return Value(names=frozenset({'socket.socket'}), constant=identity, uncertain=function.uncertain)
        if isinstance(node.func, ast.Attribute) and node.func.attr in {'connect', 'connect_ex', 'fileno', 'close'}:
            receiver = self.expr(node.func.value, env)
            if receiver.names == frozenset({'socket.socket'}) and isinstance(receiver.constant, str):
                key = '\0socket:' + receiver.constant
                if node.func.attr in {'connect', 'connect_ex'}:
                    env[key] = Value(origins=(Origin('socket:' + receiver.constant, node.lineno, uncertain=receiver.uncertain or joined.uncertain),))
                    self.event('AST_NETWORK', 'network', node, name, function)
                    return EMPTY
                if node.func.attr == 'close':
                    env[key] = EMPTY
                    return EMPTY
                return self.step(env.get(key, EMPTY), node, 'socket_descriptor')
        if name == 'os.dup2':
            destination = args[1] if len(args) > 1 else kw.get('fd2', EMPTY)
            source = args[0] if args else kw.get('fd', EMPTY)
            if type(destination.constant) is int and destination.constant in (0, 1, 2):
                env['\0fd:' + str(destination.constant)] = self.step(replace(source,
                    origins=tuple(replace(o, uncertain=o.uncertain or function.uncertain or None in kw) for o in source.origins)), node, 'redirect_standard_stream')
            return EMPTY
        if name == 'os.close' and type(first.constant) is int:
            env['\0fd:' + str(first.constant)] = EMPTY
            return EMPTY
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("write", "writelines", "read", "read_text", "read_bytes"):
            receiver = self.expr(node.func.value, env)
            if receiver.names == frozenset({"file"}) and isinstance(receiver.constant, str):
                key = "\0file:" + receiver.constant
                if node.func.attr in ("write", "writelines"):
                    env[key] = combine(env.get(key, EMPTY), self.step(first, node, "file_write"))
                    return EMPTY
                return self.step(combine(receiver, env.get(key, EMPTY)), node, "file_read")
        if name in ("getattr", "__import__", "importlib.import_module"):
            self.event("AST_INDIRECT_CALL", "indirection", node, name, joined)
            if name == "getattr" and len(args) >= 2 and isinstance(args[1].constant, str):
                return replace(args[0], names=frozenset(n + "." + args[1].constant for n in args[0].names))
            if name != "getattr" and isinstance(first.constant, str):
                return Value(names=frozenset({first.constant}), uncertain=joined.uncertain)
            self.problems.append(issue("dynamic_name", self.path, "Dynamic import/attribute name could not be resolved", node.lineno))
            return replace(joined, uncertain=True, names=frozenset(), constant=UNKNOWN)
        if name in ("os.getenv", "os.environ.get"):
            if first.constant in ('USER', 'USERNAME', 'USERDOMAIN', 'COMPUTERNAME', 'HOSTNAME'):
                return self.source('system', node, joined, name)
            if isinstance(first.constant, str) and not SECRET.search(first.constant):
                return EMPTY
            return self.source("secret", node, replace(joined, uncertain=joined.uncertain or first.constant is UNKNOWN), name)
        if name in ("os.environ.items", "os.environ.values", "os.environ.copy"):
            return self.source("secret", node, joined, name)
        if name in ("pathlib.Path", "pathlib.PosixPath", "pathlib.WindowsPath"):
            return replace(first, names=frozenset({"pathlib.Path"}))
        if name in ("pathlib.Path.home", "os.path.expanduser"):
            return Value(names=frozenset({"pathlib.Path"}), constant="~" if name.endswith(".home") else first.constant)
        if name == "os.path.join" and all(isinstance(v.constant, str) for v in args):
            return replace(joined, constant=self.limited("/".join(v.constant for v in args)), names=frozenset())
        if name in ("open", "io.open", "codecs.open", "pathlib.Path.open", "pathlib.Path.read_text", "pathlib.Path.read_bytes"):
            path_value = args[0] if args else kw.get("file", EMPTY)
            if isinstance(node.func, ast.Attribute) and name.startswith("pathlib."):
                path_value = self.expr(node.func.value, env)
            mode_index = 0 if name == "pathlib.Path.open" else 1
            mode = args[mode_index].constant if len(args) > mode_index else kw.get("mode", Value(constant="r")).constant
            if name in ("pathlib.Path.read_text", "pathlib.Path.read_bytes"):
                mode = "r"
            if isinstance(path_value.constant, str) and SENSITIVE_PATH.search(path_value.constant.replace("\\", "/")) and (not isinstance(mode, str) or "r" in mode or "+" in mode):
                result = self.source("secret", node, joined, name)
                return replace(result, names=frozenset({"file"}))
            if name.endswith("open"):
                if isinstance(path_value.constant, str) and isinstance(mode, str) and "w" in mode:
                    env["\0file:" + path_value.constant] = EMPTY
                readable = isinstance(mode, str) and ('r' in mode or '+' in mode)
                origin = ()
                if readable and isinstance(path_value.constant, str) and '\0file:' + path_value.constant not in env:
                    origin = (Origin('file', node.lineno, uncertain=function.uncertain),)
                return Value(names=frozenset({"file"}), constant=path_value.constant, origins=origin)
            if isinstance(path_value.constant, str):
                return env.get('\0file:' + path_value.constant, Value(origins=(Origin('file', node.lineno, uncertain=function.uncertain),)))
            return EMPTY
        if name in {'pickle.load', 'pickle.loads', 'dill.load', 'dill.loads', 'joblib.load', 'torch.load'}:
            first = args[0] if args else kw.get('f', kw.get('file', kw.get('filename', kw.get('data', EMPTY))))
            if name in {'joblib.load', 'torch.load'} and isinstance(first.constant, str):
                first = env.get('\0file:' + first.constant, Value(origins=(Origin('file', node.lineno),)))
            policy = kw.get('weights_only', EMPTY)
            unsafe = name != 'torch.load' or policy.constant is False
            if name == 'torch.load' and policy.constant is UNKNOWN:
                self.problems.append(issue('deserialization_policy_unknown', self.path, 'torch.load policy is not explicit; runtime version is not inferred', node.lineno))
            if unsafe:
                self.event('AST_EXECUTION', 'execution', node, name, function)
                self.correlation(node, first, 'network', 'network_to_exec', name, function.uncertain or None in kw)

                if self.context in EARLY and (name == 'torch.load' or any(o.kind in {'file', 'decoded'} and not o.uncertain for o in first.origins)):
                    self.event('AST_UNSAFE_DESERIALIZATION', 'unsafe_deserialization', node, name,
                               replace(function, uncertain=function.uncertain or None in kw))
                    self.problems.append(issue('serialized_payload_unexamined', self.path, 'Deserialization call identified; serialized payload semantics not analyzed', node.lineno))
            return EMPTY
        if name in DECODERS:
            self.event("AST_DECODE", "indirection", node, name, joined)
            result = self.source("decoded", node, self.step(joined, node, "decode"), name)
            constant = UNKNOWN
            depth = first.depth + 1
            if name != "marshal.loads" and depth <= self.config.max_decode_depth and isinstance(first.constant, (str, bytes)):
                try:
                    raw = first.constant.encode("ascii") if isinstance(first.constant, str) else first.constant
                    if name == "zlib.decompress":
                        decoder = zlib.decompressobj()
                        raw = decoder.decompress(raw, self.config.max_constant_bytes + 1)
                        if decoder.unconsumed_tail or not decoder.eof:
                            raw = b"x" * (self.config.max_constant_bytes + 1)
                    elif name in SIMPLE_DECODERS:
                        raw = SIMPLE_DECODERS[name](raw)
                    else:
                        raise ValueError("constant evaluation unsupported for this decoder")
                    constant = self.limited(raw)
                except (ValueError, UnicodeError, zlib.error):
                    pass
            return replace(result, constant=constant, depth=depth)
        if name in EXEC:
            self.event("AST_EXECUTION", "execution", node, name, function)
            if name == 'subprocess.Popen' and self.context in EARLY and self.background_origin and not function.uncertain and all(kw.get(k, EMPTY).names == frozenset({'subprocess.DEVNULL'}) for k in ('stdout', 'stderr')):
                self.event('AST_HIDDEN_BACKGROUND_PROCESS', 'hidden_background_process', node, name,
                           origin=self.background_origin)
            value = args[0] if args else kw.get("args", kw.get("source", EMPTY))
            if name == 'asyncio.create_subprocess_exec' and args and all(type(a.constant) is str for a in args):
                value = replace(combine(*args), constant=tuple(a.constant for a in args), items=tuple(args))
            if name.startswith(('subprocess.', 'asyncio.create_subprocess_')) and value.items is not None and value.items:
                selected = list(value.items[:1])
                program = selected[0].constant
                if (isinstance(program, str) and program.replace('\\', '/').rsplit('/', 1)[-1] in {'python', 'python3', 'python.exe', 'bash', 'sh'} or selected[0].names == frozenset({'@python_executable'}) and not selected[0].uncertain):
                    if len(value.items) > 2 and value.items[1].constant in ('-c', '-m'):
                        if value.items[1].constant == '-c':
                            selected.append(value.items[2])
                    elif len(value.items) > 1:
                        selected.append(value.items[1])
                value = replace(value, origins=combine(*selected).origins)
            value = replace(value, uncertain=value.uncertain or function.uncertain or bool(kw.get(None)))
            if name == 'eval' and isinstance(value.constant, (str, bytes)) and not value.uncertain and len(args) == 1 and not kw and value.names != frozenset({'@compiled:exec'}):
                self.correlation(node, value, 'decoded', 'decoded_to_exec', name)
                self.correlation(node, value, 'network', 'network_to_exec', name)
                return self.eval_expression(value.constant, node, env)
            tokens = value.constant if name not in {'exec', 'eval'} and isinstance(value.constant, tuple) else ()
            if name not in {'exec', 'eval'} and isinstance(value.constant, str):
                try:
                    tokens = tuple(shlex.split(value.constant))
                except ValueError:
                    tokens = ()
            
            interpreters = {"python", "python3", "python.exe", "python3.exe", "sh", "bash", "cmd", "powershell", "pwsh"}
            if tokens and isinstance(tokens[0], str):
                executable = tokens[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
                if (re.fullmatch(r'python(?:3(?:\.\d+)?)?(?:\.exe)?', executable)
                        and len(tokens) >= 3 and tokens[1] == '-c' and isinstance(tokens[2], str)
                        and not value.uncertain and not function.uncertain and None not in kw
                        and (isinstance(value.constant, tuple) and kw.get('shell', Value(constant=False)).constant is False
                             or (name in {'os.system', 'os.popen', 'posix.system'} or name.startswith('asyncio.create_subprocess_'))
                             and '$' not in tokens[2] and '`' not in tokens[2])):
                    self.literal_payload(tokens[2], node, {}, kind='python-c')
                if executable in {'sh', 'bash', 'dash', 'zsh', 'ksh'} and tokens[1:] == ('-i',) and not any(k in kw for k in ('stdin', 'stdout')):
                    input_flow, output_flow = env.get('\0fd:0', EMPTY), env.get('\0fd:1', EMPTY)
                    for origin in input_flow.origins:
                        peers = [o for o in output_flow.origins if o.kind == origin.kind and o.kind.startswith('socket:')]
                        if peers:
                            trace = tuple(dict.fromkeys(origin.steps + peers[0].steps))
                            witness = replace(origin, steps=trace, uncertain=origin.uncertain or peers[0].uncertain)
                            self.correlation(node, Value(origins=(witness,)), origin.kind, 'socket_to_shell', name,
                                             function.uncertain or None in kw or input_flow.uncertain or output_flow.uncertain)
                destination = command_download(tokens)
                if destination and not function.uncertain and None not in kw and kw.get('shell', Value(constant=False)).constant is False:
                    self.event('AST_NETWORK', 'network', node, executable + ':download', function)
                    env['\0file:' + destination] = Value(origins=(Origin('network', node.lineno, ((node.lineno, 'command_download'),)),))
                executed_paths = tokens[:1]
                if name in {'os.system', 'os.popen', 'posix.system'} and executable == 'start' and len(tokens) == 2 and not tokens[1].startswith(('-', '/')):
                    executed_paths = tokens[1:2]
                if executable in interpreters and len(tokens) > 1:

                    if isinstance(tokens[1], str) and not tokens[1].startswith('-'):
                        executed_paths += tokens[1:2]
                for token in executed_paths:
                    if isinstance(token, str) and "\0file:" + token in env:
                        value = combine(value, env["\0file:" + token])
                
                shell_text = value.constant if isinstance(value.constant, str) else ""
                shell_enabled = name in {"os.system", "os.popen", "posix.system"} or name.startswith("asyncio.create_subprocess_") or kw.get("shell", EMPTY).constant is True
                if executable in {"sh", "bash"} and len(tokens) == 3 and tokens[1] == '-c':
                    shell_text, shell_enabled = tokens[2], True
                if shell_enabled and literal_download_pipe(shell_text):
                    value = combine(value, Value(origins=(Origin("network", node.lineno, ((node.lineno, "shell_pipe"),)),)))
                if shell_enabled and reverse_shell(shell_text):
                    shell_value = Value(origins=(Origin('socket', node.lineno, ((node.lineno, 'shell_tcp_redirection'),)),))
                    self.correlation(node, shell_value, 'socket', 'socket_to_shell', name, function.uncertain or None in kw)
                if shell_enabled and environment_to_http(shell_text):
                    shell_value = Value(origins=(Origin('secret', node.lineno, ((node.lineno, 'shell_environment_substitution'),)),))
                    self.correlation(node, shell_value, 'secret', 'secret_to_network', 'shell:environment_to_http', function.uncertain or None in kw)
                if executable in {"powershell", "powershell.exe", "pwsh", "pwsh.exe"}:
                    for i, token in enumerate(tokens[:-1]):
                        if isinstance(token, str) and token.lower() in {"-enc", "-encodedcommand", "-e"}:
                            try:
                                raw = base64.b64decode(str(tokens[i+1]), validate=True)
                                if len(raw) <= self.config.max_constant_bytes and raw.decode("utf-16-le").strip():
                                    value = combine(value, Value(origins=(Origin("decoded", node.lineno, ((node.lineno, "powershell_encoded_command"),)),)))
                            except (ValueError, UnicodeError):
                                pass
            sink_uncertain = function.uncertain or None in kw or any(isinstance(arg, ast.Starred) for arg in node.args)
            self.correlation(node, value, "decoded", "decoded_to_exec", name, sink_uncertain)
            self.correlation(node, value, "network", "network_to_exec", name, sink_uncertain)
            self.correlation(node, value, "file", "file_to_exec", name, sink_uncertain)
            if name in {"exec", "eval"} and isinstance(value.constant, (str, bytes)):
                self.literal_payload(value.constant, node, env)
            if name in {"subprocess.check_output", "os.popen"} and tokens and tokens[0] in {"whoami", "hostname", "getmac", "ifconfig", "ipconfig"}:
                return self.source("system", node, joined, name)
            return EMPTY
        if name == "compile":
            self.event("AST_COMPILE", "indirection", node, name, joined)
            mode = args[2] if len(args) > 2 else kw.get('mode', EMPTY)
            if mode.constant in ('eval', 'exec', 'single'):
                return self.step(replace(first, names=frozenset({'@compiled:eval' if mode.constant == 'eval' else '@compiled:exec'})), node, "compile")
            return self.step(replace(first, constant=UNKNOWN, uncertain=True,
                                     origins=tuple(replace(o, uncertain=True) for o in first.origins)), node, 'compile')
        if name in NETWORK_LOOKUPS:
            self.event("AST_NETWORK", "network", node, name, function)
            sink_uncertain = function.uncertain or None in kw or any(isinstance(arg, ast.Starred) for arg in node.args)
            self.correlation(node, joined, "secret", "secret_to_network", name + ":query", sink_uncertain)
            self.correlation(node, joined, "system", "system_to_network", name + ":query", sink_uncertain)
            if self.context in EARLY:
                self.correlation(node, joined, 'file', 'file_to_network', name + ':query', sink_uncertain)
            return self.source("network", node, EMPTY, name)
        if name in ("requests.Session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession", "socket.socket") or name in NETWORK_CLIENTS:
            if name in NETWORK_CONNECT_CALLS:
                self.event("AST_NETWORK", "network", node, name, function)
            return Value(names=frozenset({name}))
        if name == "urllib.request.Request":
            
            return self.step(replace(joined, names=frozenset({name})), node, "request_constructor")
        http = bool(re.match(r"^(requests(?:\.Session)?|httpx(?:\.(?:AsyncClient|Client))?|aiohttp\.ClientSession)\.(get|post|put|patch|delete|request|head|options)$", name))
        urlopen = name in ("urllib.request.urlopen", "urllib.request.urlretrieve")
        socket_send = name in ("socket.socket.send", "socket.socket.sendall", "socket.socket.sendto")
        extra_sink = name in NETWORK_SINKS
        if http or urlopen or socket_send or extra_sink:
            self.event("AST_NETWORK", "network", node, name, function)
            url = EMPTY
            if socket_send:
                payload = args[0] if args else kw.get("data", EMPTY)
            elif extra_sink:
                payload = combine(*args, *kw.values())
            else:
                skip = 2 if name.endswith(".request") else 1
                payload = combine(*args[skip:], *(v for k, v in kw.items() if k in {"data", "json", "headers", "params", "cookies", "files", "auth"}))
                if urlopen:
                    data_index = 3 if name.endswith(".urlretrieve") else 1
                    payload = args[data_index] if len(args) > data_index else kw.get("data", EMPTY)
                
                url = args[1] if name.endswith(".request") and len(args) > 1 else first
                url = kw.get("url", url)
            if url.origins:
                sink_uncertain = function.uncertain or None in kw or any(isinstance(arg, ast.Starred) for arg in node.args)
                self.correlation(node, url, "secret", "secret_to_network", name + ":url", sink_uncertain)
                self.correlation(node, url, "system", "system_to_network", name + ":url", sink_uncertain)
                if self.context in EARLY:
                    self.correlation(node, url, 'file', 'file_to_network', name + ':url', sink_uncertain)
            payload = replace(payload, uncertain=payload.uncertain or joined.uncertain or None in kw)
            sink_uncertain = function.uncertain or None in kw or any(isinstance(arg, ast.Starred) for arg in node.args)
            self.correlation(node, payload, "secret", "secret_to_network", name + ":payload", sink_uncertain)
            self.correlation(node, payload, "system", "system_to_network", name + ":payload", sink_uncertain)
            if self.context in EARLY:
                self.correlation(node, payload, 'file', 'file_to_network', name + ':payload', sink_uncertain)
            if extra_sink:
                return EMPTY
            result = replace(self.source("network", node, EMPTY, name), names=frozenset({"response"}))
            if name == "urllib.request.urlretrieve":
                destination = args[1] if len(args) > 1 else kw.get("filename", EMPTY)
                if isinstance(destination.constant, str):
                    env["\0file:" + destination.constant] = self.step(result, node, "file_write")
            return result
        if name in ("base64.b64encode", "base64.urlsafe_b64encode", "base64.b32encode", "base64.b16encode", "base64.b85encode", "base64.a85encode", "zlib.compress", "gzip.compress", "bz2.compress", "lzma.compress", "json.dumps", "urllib.parse.urlencode", "urllib.parse.quote", "urllib.parse.quote_plus", "str", "bytes", "dict", "list", "tuple", "set"):
            return self.step(replace(joined, names=frozenset(), constant=UNKNOWN), node, "transform")
        if isinstance(node.func, ast.Attribute) and node.func.attr in ("read", "read_bytes", "read_text", "decode", "encode", "format", "join", "json"):
            receiver = self.expr(node.func.value, env)
            if node.func.attr == 'json' and receiver.names == frozenset({'response'}):
                return self.step(replace(receiver, names=frozenset({'@json'}), constant=UNKNOWN), node, 'json_parse')
            return self.step(replace(combine(receiver, joined), names=frozenset(), constant=UNKNOWN), node, "transform")
        if joined.origins:
            self.problems.append(issue("unknown_propagation", self.path, "Unknown call propagation; side effects not modeled", node.lineno))
            return self.step(replace(joined, uncertain=True, names=frozenset(), constant=UNKNOWN,
                                     origins=tuple(replace(o, uncertain=True) for o in joined.origins)), node, "unknown_call")
        return EMPTY

    def eval_expression(self, value, node, env):
        
        if self.payload_depth >= self.config.max_decode_depth:
            self.problems.append(issue('payload_depth', self.path, 'Literal expression depth exceeded', node.lineno))
            return EMPTY
        try:
            tree = ast.parse(value, mode='eval', feature_version=(3, min(self.config.grammar_minor, sys.version_info.minor)))
            stack=[(tree,0)]; count=0
            while stack:
                child,depth=stack.pop(); count+=1; self.tick()
                if count > self.config.max_ast_nodes or depth > self.config.max_ast_depth:
                    raise BudgetExceeded('Literal expression AST budget exceeded')
                stack.extend((c,depth+1) for c in ast.iter_child_nodes(child))
        except (SyntaxError, UnicodeError, ValueError) as exc:
            if isinstance(exc, BudgetExceeded):
                raise
            return EMPTY
        self.payload_depth += 1
        try:
            ast.increment_lineno(tree, node.lineno-1)
            return self.expr(tree.body, env)
        finally:
            self.payload_depth -= 1

    def literal_payload(self, value, node, env, kind='exec'):
        if self.payload_depth >= self.config.max_decode_depth:
            self.problems.append(issue("payload_depth", self.path, "Literal exec expansion depth exceeded", node.lineno))
            return
        try:
            tree = ast.parse(value, filename="<literal-exec>", feature_version=(3, min(self.config.grammar_minor, sys.version_info.minor)))
            stack = [(tree, 0)]
            count = 0
            while stack:
                child, depth = stack.pop(); count += 1
                self.tick()
                if count > self.config.max_ast_nodes or depth > self.config.max_ast_depth:
                    raise BudgetExceeded("literal payload AST budget")
                stack.extend((c, depth+1) for c in ast.iter_child_nodes(child))
        except BudgetExceeded:
            raise
        except (SyntaxError, UnicodeError, ValueError):
            return
        old_path, old_scope = self.path, self.scope
        queued_before = len(self.functions)
        self.path += f"::<{kind}@{node.lineno}>"
        self.scope += f".<literal-{kind}>"
        self.payload_depth += 1
        before = set(self.events)
        payload_env, old_module = env.copy(), self.module_env
        if kind == 'python-c':
            self.module_env = payload_env
        try:
            self.block(tree.body, payload_env)
            added = [e for key,e in self.events.items() if key not in before]

            if self.context == "startup" and any(e['group']=='network' and e['certainty']=='confirmed' for e in added) and any(e['group']=='execution' and e['certainty']=='confirmed' for e in added):
                expanded_path = self.path
                self.path = old_path
                self.event("AST_STARTUP_NETWORK_EXEC", "startup_network_exec", node, "literal startup program", contour="ast")
                self.path = expanded_path
        finally:
            if len(self.functions) > queued_before:
                self.problems.append(issue("literal_function_boundary", old_path, "Uncalled functions inside literal exec are outside the separate-function pass", node.lineno))
                del self.functions[queued_before:]
            self.payload_depth -= 1
            self.path, self.scope = old_path, old_scope
            self.module_env = old_module

    def lambda_call(self, node, env):
        
        lam = node.func
        for x in [*lam.args.defaults, *lam.args.kw_defaults]:
            if x is not None:
                self.expr(x, env)
        args = [self.expr(x, env) for x in node.args]
        kw = {k.arg: self.expr(k.value, env) for k in node.keywords}
        joined = combine(*args, *kw.values())
        dynamic = None in kw or any(isinstance(a, ast.Starred) for a in node.args)
        joined = replace(joined, uncertain=joined.uncertain or dynamic)
        if dynamic:
            self.problems.append(issue("dynamic_arguments", self.path, "Expanded call arguments are not resolved exactly", node.lineno))
        if self.lambda_depth >= self.config.max_call_depth or lam.args.vararg or lam.args.kwarg:
            self.problems.append(issue("call_boundary", self.path, "Lambda call exceeds supported signature/depth", node.lineno))
            return replace(joined, uncertain=True, names=frozenset(), constant=UNKNOWN,
                           origins=tuple(replace(o, uncertain=True) for o in joined.origins))
        local = env.copy()
        positional = [*lam.args.posonlyargs, *lam.args.args]
        parameters = {p.arg for p in positional + lam.args.kwonlyargs}
        invalid = (len(args) > len(positional) or any(k not in parameters for k in kw)
                   or any(p.arg in kw for p in lam.args.posonlyargs)
                   or any(p.arg in kw for p in positional[:len(args)]))
        defaults = [None] * (len(positional) - len(lam.args.defaults)) + list(lam.args.defaults)
        invalid |= any(i >= len(args) and p.arg not in kw and default is None for i, (p, default) in enumerate(zip(positional, defaults)))
        invalid |= any(p.arg not in kw and default is None for p, default in zip(lam.args.kwonlyargs, lam.args.kw_defaults))
        if invalid:
            self.problems.append(issue("call_binding", self.path, "Arguments do not match the lambda signature", node.lineno))
            return EMPTY
        for index, (parameter, default) in enumerate(zip(positional, defaults)):
            local[parameter.arg] = args[index] if index < len(args) else kw[parameter.arg] if parameter.arg in kw else self.expr(default, local) if default else EMPTY
        for parameter, default in zip(lam.args.kwonlyargs, lam.args.kw_defaults):
            local[parameter.arg] = kw[parameter.arg] if parameter.arg in kw else self.expr(default, local) if default else EMPTY
        self.lambda_depth += 1
        try:
            result = self.expr(lam.body, local)
        finally:
            self.lambda_depth -= 1
        for key, value in local.items():
            if key.startswith("\0"):
                env[key] = value
        return self.step(result, node, "lambda_call")

    def package_call(self, name, node, args, kw, caller):
        self.module_index.calls += 1
        if self.module_index.calls > self.config.max_interprocedural_calls or self.module_index.steps >= self.config.max_interprocedural_steps:
            self.problems.append(issue('interprocedural_boundary', self.path, 'Cross-module call budget exceeded', node.lineno))
            return EMPTY
        path, definition, exports = self.module_index.definition(name)
        if definition is None:
            self.problems.append(issue('call_boundary', self.path, 'Local module export is unresolved', node.lineno))
            return EMPTY
        if any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)) and n is not definition for n in ast.walk(definition)):
            self.problems.append(issue('call_boundary', path, 'Imported closures/classes are unresolved', definition.lineno))
            return EMPTY
        
        if any(d is not None and not isinstance(d, ast.Constant) for d in [*definition.args.defaults, *definition.args.kw_defaults]):
            self.problems.append(issue('call_boundary', self.path, 'Imported function has dynamic defaults', node.lineno))
            return EMPTY
        args = [self.step(v, node, 'call_argument') for v in args]
        kw = {k: self.step(v, node, 'call_argument') for k,v in kw.items()}
        old_path, old_module, old_scope = self.path, self.module_env, self.scope
        self.local_functions[name] = (definition, dict(exports), '<module>.' + definition.name)
        self.path, self.module_env, self.scope = path, dict(exports), '<imported-call>'
        self.external_depth += 1
        try:
            value = self.inline_call(name, node, args, kw, caller)
        except CallBudgetExceeded:
            self.problems.append(issue('interprocedural_boundary', path, 'Cross-module step budget exceeded', definition.lineno))
            value = EMPTY
        finally:
            self.external_depth -= 1
            self.path, self.module_env, self.scope = old_path, old_module, old_scope
        return self.step(value, node, 'call_return')

    def inline_call(self, name, node, args, kw, caller):
        definition, inherited, scope = self.local_functions[name]
        if (len(self.call_stack) >= (self.config.max_call_depth if self.config.interprocedural else 3)
                or name in self.call_stack or definition.decorator_list or definition.args.vararg or definition.args.kwarg):
            self.problems.append(issue("call_boundary", self.path, "Local call exceeds supported depth/signature", node.lineno))
            value = combine(*args, *kw.values())
            return replace(value, uncertain=True, names=frozenset(), constant=UNKNOWN, origins=tuple(replace(o,uncertain=True) for o in value.origins))
        
        shape_key = (id(definition), self.config.interprocedural)
        if shape_key not in self.function_shapes:
            nodes = list(ast.walk(definition))
            unsupported = any(isinstance(n, (ast.Yield, ast.YieldFrom, ast.Global, ast.Nonlocal)) for n in nodes)
            unsupported |= any(isinstance(n, ast.Return) for stmt in nodes
                               if isinstance(stmt, ast.Match) or not self.config.interprocedural and isinstance(stmt, (ast.If, ast.For, ast.While, ast.Try))
                               for n in ast.walk(stmt))
            unsupported |= any(isinstance(n, (ast.Return, ast.Raise, ast.Break, ast.Continue)) for stmt in nodes if isinstance(stmt, ast.Try)
                               for final in stmt.finalbody for n in ast.walk(final))
            self.function_shapes[shape_key] = unsupported
        if self.function_shapes[shape_key]:
            self.problems.append(issue('call_boundary', self.path, 'Global mutation, generator or complex return control flow is unresolved', definition.lineno))
            value = combine(*args, *kw.values())
            return replace(value, uncertain=True, names=frozenset(), constant=UNKNOWN, origins=tuple(replace(o,uncertain=True) for o in value.origins))
        local = dict(inherited)
        local.update(caller if self.scope == "<module>" else self.module_env)
        local.update({k:v for k,v in caller.items() if k.startswith('\0file:')})
        positional = [*definition.args.posonlyargs, *definition.args.args]
        parameters = {p.arg for p in positional + definition.args.kwonlyargs}
        invalid = (len(args) > len(positional) or any(k not in parameters for k in kw)
                   or any(p.arg in kw for p in definition.args.posonlyargs)
                   or any(p.arg in kw for p in positional[:len(args)]))
        defaults = [None] * (len(positional) - len(definition.args.defaults)) + list(definition.args.defaults)
        invalid |= any(i >= len(args) and p.arg not in kw and default is None for i,(p,default) in enumerate(zip(positional, defaults)))
        invalid |= any(p.arg not in kw and default is None for p,default in zip(definition.args.kwonlyargs, definition.args.kw_defaults))
        if invalid:
            self.problems.append(issue('call_binding', self.path, 'Arguments do not match the local function signature', node.lineno))
            return EMPTY
        for index, (parameter, default) in enumerate(zip(positional, defaults)):
            local[parameter.arg] = args[index] if index < len(args) else kw[parameter.arg] if parameter.arg in kw else self.expr(default, local) if default else EMPTY
        for parameter, default in zip(definition.args.kwonlyargs, definition.args.kw_defaults):
            local[parameter.arg] = kw[parameter.arg] if parameter.arg in kw else self.expr(default, local) if default else EMPTY
        for child in ast.walk(definition):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store) and child.id not in parameters:
                local[child.id] = EMPTY
            elif isinstance(child, (ast.Import, ast.ImportFrom)):
                for alias in child.names:
                    local[alias.asname or alias.name.split('.')[0]] = EMPTY
        old_scope, old_returns = self.scope, self.returns
        self.scope, self.returns = scope, []
        self.call_stack.append(name)
        try:
            self.block(definition.body, local)
            result = combine(*self.returns)
            if not name.startswith('@package:'):
                result = self.step(result, node, "local_call_return")
            for key, value in local.items():
                if key.startswith("\0file:"):
                    caller[key] = value
            return result
        finally:
            self.call_stack.pop()
            self.scope, self.returns = old_scope, old_returns

    def assign(self, target, value, env):
        value = self.step(value, target, "assignment")
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, (ast.Tuple, ast.List)):
            if value.items is not None and len(value.items) == len(target.elts) and not any(isinstance(t, ast.Starred) for t in target.elts):
                for item, member in zip(target.elts, value.items):
                    self.assign(item, member, env)
            else:
                for item in target.elts:
                    self.assign(item, replace(value, constant=UNKNOWN, items=None), env)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            if isinstance(target, ast.Subscript):
                container, key = self.expr(target.value, env), self.expr(target.slice, env)
                if container.names == frozenset({'os.environ'}) and isinstance(key.constant, str) and not SECRET.search(key.constant):

                    return
            root = target.value
            while isinstance(root, (ast.Subscript, ast.Attribute)):
                root = root.value
            if isinstance(root, ast.Name):
                merged = combine(env.get(root.id, EMPTY), value)
                env[root.id] = replace(merged, constant=UNKNOWN, uncertain=True, origins=tuple(replace(o,uncertain=True) for o in merged.origins))

    def block(self, body, env):
        for node in body:
            self.tick()
            if isinstance(node, ast.Import):
                for alias in node.names:
                    module = alias.name if alias.asname else alias.name.split('.')[0]
                    resolved = self.module_index.imported(self.path, module) if self.module_index else None
                    env[alias.asname or alias.name.split(".")[0]] = resolved if resolved is not None else Value(names=frozenset({module}))
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name == "*":
                        self.problems.append(issue("star_import", self.path, "Wildcard import cannot be resolved", node.lineno))
                    else:
                        name = ("." * node.level) + (node.module or "") + "." + alias.name
                        resolved = self.module_index.imported(self.path, node.module or '', node.level, alias.name) if self.module_index else None
                        env[alias.asname or alias.name] = resolved if resolved is not None else Value(names=frozenset({name}))
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value = self.expr(node.value, env)
                if isinstance(node, ast.AugAssign):
                    value = combine(self.expr(node.target, env), value)
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    self.assign(target, value, env)
            elif isinstance(node, ast.Delete):
                for target in node.targets:
                    self.assign(target, EMPTY, env)
            elif isinstance(node, ast.Expr):
                self.expr(node.value, env)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for expression in [*node.decorator_list, *node.args.defaults, *node.args.kw_defaults]:
                    self.expr(expression, env)
                symbol = "@local:" + self.path + ':' + str(node.lineno) + ":" + self.scope + "." + node.name
                self.local_functions[symbol] = (node, env.copy(), self.scope + "." + node.name)
                env[node.name] = Value(names=frozenset({symbol})) if isinstance(node, ast.FunctionDef) and not node.decorator_list else EMPTY
                activation = "build" if node.name == "run" and self.scope.split(".")[-1] in self.command_classes else "unknown"
                self.functions.append((node, env.copy(), self.scope + "." + node.name, activation))
            elif isinstance(node, ast.ClassDef):
                for expression in [*node.bases, *node.decorator_list, *(k.value for k in node.keywords)]:
                    self.expr(expression, env)
                scope = self.scope; self.scope += "." + node.name
                self.block(node.body, env.copy()); self.scope = scope
                env[node.name] = EMPTY
            elif isinstance(node, ast.If):
                test = self.expr(node.test, env)
                if test.constant is not UNKNOWN:
                    if self.block(node.body if test.constant else node.orelse, env):
                        return True
                else:
                    a, b = env.copy(), env.copy()
                    old_context = self.context
                    is_main_guard = isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__" and any(isinstance(v, ast.Constant) and v.value == "__main__" for v in node.test.comparators)
                    if is_main_guard:
                        self.context = "unknown"
                    end_a = self.block(node.body, a)
                    self.context = old_context
                    end_b = self.block(node.orelse, b)
                    continuing = [s for s, ended in ((a,end_a),(b,end_b)) if not ended]
                    if not continuing:
                        return True
                    env.clear(); env.update(merge_states(*continuing))
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
                original = env.copy()
                if isinstance(node, ast.While):
                    condition = self.expr(node.test, env)
                    if condition.constant is not UNKNOWN and not condition.constant:
                        self.block(node.orelse, env); continue
                    iterable = None
                else:
                    iterable = self.expr(node.iter, env)
                    if iterable.constant == ():
                        self.block(node.orelse, env); continue
                for _ in range(self.config.max_loop_iterations):
                    branch = env.copy()
                    if iterable is not None:
                        self.assign(node.target, iterable, branch)
                    ended = self.block(node.body, branch)
                    merged = merge_states(original, branch, env)
                    if ended:
                        env.clear(); env.update(merged)
                        if isinstance(node, ast.While) and condition.constant is True:
                            return True
                        break
                    if merged == env:
                        break
                    env.clear(); env.update(merged)
                else:
                    self.problems.append(issue("loop_budget", self.path, "Loop state did not converge within budget", node.lineno))
                self.block(node.orelse, env)
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    value = self.expr(item.context_expr, env)
                    if item.optional_vars:
                        self.assign(item.optional_vars, value, env)
                if self.block(node.body, env):
                    return True
            elif isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
                before = env.copy(); branches = []; finished = []
                good = env.copy()
                ended = self.block(node.body, good)
                if not ended:
                    ended = self.block(node.orelse, good)
                (finished if ended else branches).append(good)
                for handler in node.handlers:
                    branch = merge_states(before, good)
                    
                    for key, value in list(branch.items()):
                        if value != before.get(key, EMPTY):
                            existing = {(o.kind, o.path, o.line) for o in before.get(key, EMPTY).origins if not o.uncertain}
                            branch[key] = replace(value, uncertain=True, origins=tuple(
                                replace(o, uncertain=(o.kind, o.path, o.line) not in existing) for o in value.origins))
                    if handler.name:
                        branch[handler.name] = EMPTY
                    ended = self.block(handler.body, branch)
                    (finished if ended else branches).append(branch)
                env.clear(); env.update(merge_states(*(branches or finished)))
                if self.block(node.finalbody, env) or not branches:
                    return True
            elif isinstance(node, ast.Match):
                value = self.expr(node.subject, env)
                branches = [env.copy()]
                for case in node.cases:
                    branch = env.copy()
                    for pattern in ast.walk(case.pattern):
                        name = getattr(pattern, "name", None)
                        if name:
                            branch[name] = value
                    self.expr(case.guard, branch); self.block(case.body, branch); branches.append(branch)
                env.clear(); env.update(merge_states(*branches))
            elif isinstance(node, (ast.Return, ast.Raise)):
                value = self.expr(getattr(node, "value", None) or getattr(node, "exc", None), env)
                if isinstance(node, ast.Return) and self.returns is not None:
                    self.returns.append(value)
                return True
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                self.problems.append(issue("scope_boundary", self.path, "Global/nonlocal mutation not modeled across functions", node.lineno))
            elif isinstance(node, (ast.Break, ast.Continue)):
                break
            else:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child, ast.expr):
                        self.expr(child, env)

    def fallback_scan(self, raw):

        try:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            text = raw.decode(encoding)
        except (SyntaxError, UnicodeError):
            return
        hits = [0]

        def emit(dotted, row):
            kind = _fallback_kind(dotted)
            if kind and hits[0] < 300:
                rule, group = kind
                self.event(rule, group, ast.Constant(value=None, lineno=row), dotted, Value(uncertain=True))
                hits[0] += 1

        pending, tokens_seen, damaged_at = [], 0, None
        try:
            for tok in tokenize.generate_tokens(io.StringIO(text).readline):
                tokens_seen += 1
                if tokens_seen > 2_000_000 or hits[0] >= 300:
                    break
                ttype, tstr, start = tok.type, tok.string, tok.start
                if ttype == tokenize.NAME:
                    pending.append((tstr, start[0]))
                    if len(pending) > 8:
                        pending.pop(0)
                elif ttype == tokenize.OP and tstr == "." and pending:
                    pending.append(("", start[0]))
                elif ttype == tokenize.OP and tstr == "(":
                    raw_names = [s for s, _ in pending if s]
                    row = pending[-1][1] if pending else start[0]
                    pending = []
                    if not raw_names:
                        continue
                    if raw_names[0] in {"def", "class"} or (len(raw_names) > 1 and raw_names[0] == "async" and raw_names[1] == "def"):
                        continue  
                    names = [s for s in raw_names if s not in FALLBACK_KEYWORDS]
                    if names:
                        emit(".".join(names), row)
                else:
                    pending = []
        except tokenize.TokenError as exc:
            damaged_at = exc.args[1][0] if len(exc.args) > 1 and isinstance(exc.args[1], tuple) else None
        except (SyntaxError, UnicodeError, IndentationError, ValueError):
            return
        if damaged_at is None or hits[0] >= 300:
            return

        for row, line in enumerate(text.splitlines()[damaged_at - 1:], damaged_at):
            if hits[0] >= 300:
                break
            if line.lstrip().startswith("#"):
                continue
            code = line.split("#", 1)[0]
            for match in _FALLBACK_CALL.finditer(code):
                if _FALLBACK_DEF.search(code[:match.start()].rstrip()):
                    continue
                parts = [s for s in match.group(1).split(".") if s not in FALLBACK_KEYWORDS]
                if parts:
                    emit(".".join(parts), row)

    def analyze(self, raw):
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        text = raw.decode(encoding)
        grammar = min(self.config.grammar_minor, sys.version_info.minor)
        tree = ast.parse(text, filename="<artifact>", feature_version=(3, grammar))
        count = 0
        stack = [(tree, 0)]
        while stack:
            node, depth = stack.pop(); count += 1
            if count > self.config.max_ast_nodes or depth > self.config.max_ast_depth:
                raise BudgetExceeded("AST size/depth budget exceeded")
            stack.extend((c, depth + 1) for c in ast.iter_child_nodes(node))
            if self.context == "build" and isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "cmdclass" and isinstance(kw.value, ast.Dict):
                        self.command_classes.update(v.id for v in kw.value.values if isinstance(v, ast.Name))
        env = {}
        self.module_env = env
        self.block(tree.body, env)
        
        done = set()
        while self.functions:
            node, inherited, scope, activation = self.functions.pop(0)
            key = (node.lineno, scope)
            if key in done:
                continue
            done.add(key)
            bindings = merge_states(env, inherited)

            for name, value in env.items():
                if name not in inherited and len(value.names) == 1 and not value.uncertain:
                    symbol = next(iter(value.names))
                    if symbol in self.local_functions:
                        bindings[name] = value
            local = {k: replace(v, origins=(), constant=UNKNOWN) for k, v in bindings.items()}
            
            body = [node.body] if isinstance(node, ast.Lambda) else node.body
            for statement in body:
                stack = [statement]
                while stack:
                    child = stack.pop()
                    if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        local[child.name] = EMPTY
                        continue
                    if isinstance(child, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                        continue  
                    if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                        local[child.id] = EMPTY
                    if isinstance(child, (ast.Import, ast.ImportFrom)):
                        for alias in child.names:
                            local[alias.asname or alias.name.split(".")[0]] = EMPTY
                    stack.extend(ast.iter_child_nodes(child))
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs, node.args.vararg, node.args.kwarg]:
                if arg:
                    local[arg.arg] = EMPTY
            self.scope, self.context = scope, activation
            if isinstance(node, ast.Lambda):
                self.expr(node.body, local)
            else:
                self.block(node.body, local)
        return count

def analyze_source(raw, path, config, context="import", module_index=None):
    analyzer = Analyzer(path, config, context, module_index)
    parsed, nodes = True, 0
    binary = native_format(raw)
    if binary and path.lower().endswith(('.py', '.pth')):
        analyzer.event('AST_NATIVE_MASQUERADE', 'native_masquerade', ast.Constant(value=None, lineno=1), binary + ' header')
        return {'events': list(analyzer.events.values()), 'issues': [issue('native_masquerade', path, 'Native executable header in a Python source file; native behavior not analyzed', 1)],
                'parsed': False, 'complete': False, 'ast_nodes': 0}
    try:
        nodes = analyzer.analyze(raw)
    except (SyntaxError, UnicodeError, LookupError) as exc:
        parsed = False
        analyzer.problems.append(issue("parse_error", path, "Unsupported or invalid Python source", getattr(exc, "lineno", 0) or 0))
        analyzer.fallback_scan(raw)
    except (BudgetExceeded, RecursionError, MemoryError):
        parsed = False
        analyzer.problems.append(issue("analysis_budget", path, "Analysis resource budget exceeded"))
    return {"events": list(analyzer.events.values()), "issues": analyzer.problems, "parsed": parsed,
            "complete": parsed and not analyzer.problems, "ast_nodes": nodes}
