import ast
import io
import posixpath
import sys
import tokenize

from .common import issue

class ModuleIndex:
    def __init__(self, sources, config):
        self.sources = {p: raw for p, raw in sources.items() if p.endswith('.py')}
        self.config = config
        self.cache = {}
        self.loading = set()
        self.issues = []
        self.calls = 0
        self.steps = 0
        self._boundaries = set()

    def boundary(self, path, message):
        if (path, message) not in self._boundaries:
            self._boundaries.add((path, message))
            self.issues.append(issue('interprocedural_boundary', path, message))

    def find(self, base):
        choices = [p for p in (base + '.py', base + '/__init__.py') if p in self.sources]
        return choices[0] if len(choices) == 1 else None

    def resolve(self, current, module, level=0):
        directory = posixpath.dirname(current)
        if level:
            if directory + '/__init__.py' not in self.sources:
                return None
            root = directory
            for _ in range(level - 1):
                root = posixpath.dirname(root)
                if root + '/__init__.py' not in self.sources:
                    return None
        else:
            root = directory
            while root and root + '/__init__.py' in self.sources:
                root = posixpath.dirname(root)
        base = posixpath.join(root, module.replace('.', '/')) if module else root
        return self.find(base.rstrip('/'))

    def imported(self, current, module, level=0, member=None):
        from .syntax import Value
        path = self.resolve(current, module, level)
        if member is not None:
            
            sub = self.resolve(current, '.'.join(x for x in (module, member) if x), level)
            if path:
                return Value(names=frozenset({'@export:' + path + '#' + member}))
            if sub:
                return Value(names=frozenset({'@module:' + sub}))
            return None if not path else Value()
        return Value(names=frozenset({'@module:' + path})) if path else None

    def materialize(self, value):
        from .syntax import EMPTY
        from dataclasses import replace
        seen = set()
        uncertain = value.uncertain
        while len(value.names) == 1 and next(iter(value.names)).startswith('@export:'):
            symbol = next(iter(value.names))
            path, member = symbol[8:].rsplit('#', 1)
            if symbol in seen:
                self.boundary(path, 'Cyclic re-export is unresolved')
                return EMPTY
            seen.add(symbol)
            value = self.attribute(path, member)
            uncertain |= value.uncertain
        return replace(value, uncertain=uncertain)

    def attribute(self, path, member):
        from .syntax import Value
        exports = self.exports(path)
        if member in exports:
            return exports[member]
        if path.endswith('/__init__.py'):
            sub = self.find(path[:-12] + '/' + member)
            if sub:
                return Value(names=frozenset({'@module:' + sub}))
        return Value()

    def exports(self, path):
        from .syntax import Value, EMPTY
        if path in self.loading:
            self.boundary(path, 'Cyclic re-export is unresolved')
            return {}
        if path in self.cache:
            return self.cache[path][0]
        if len(self.cache) >= self.config.max_interprocedural_modules:
            self.boundary(path, 'Module index budget exceeded')
            return {}
        self.cache[path] = ({}, {})
        self.loading.add(path)
        try:
            raw = self.sources[path]
            encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
            tree = ast.parse(raw.decode(encoding), feature_version=(3, min(self.config.grammar_minor, sys.version_info.minor)))
            stack = [(tree, 0)]; count = 0
            while stack:
                node, depth = stack.pop(); count += 1
                if count > self.config.max_ast_nodes or depth > self.config.max_ast_depth:
                    self.boundary(path, 'Indexed module AST budget exceeded'); return {}
                stack.extend((c, depth+1) for c in ast.iter_child_nodes(node))
            exports, definitions = self.cache[path]
            invalid = set()
            for stmt in tree.body:
                if isinstance(stmt, ast.Import):
                    for a in stmt.names:
                        module = a.name if a.asname else a.name.split('.')[0]
                        exports[a.asname or module] = self.imported(path, module) or Value(names=frozenset({module}))
                elif isinstance(stmt, ast.ImportFrom):
                    for a in stmt.names:
                        if a.name == '*':
                            self.boundary(path, 'Wildcard exports are unresolved'); continue
                        value = self.imported(path, stmt.module or '', stmt.level, a.name)
                        exports[a.asname or a.name] = value if value is not None else Value(names=frozenset({'.'*stmt.level + (stmt.module or '') + '.' + a.name}))
                elif isinstance(stmt, ast.FunctionDef):
                    definitions[stmt.name] = stmt
                    exports[stmt.name] = Value(names=frozenset({'@package:' + path + '#' + stmt.name})) if not stmt.decorator_list else EMPTY
                elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    value = Value(constant=stmt.value.value) if isinstance(stmt.value, ast.Constant) and (not isinstance(stmt.value.value, (str, bytes)) or len(stmt.value.value) <= self.config.max_constant_bytes) else EMPTY
                    for target in targets:
                        if isinstance(target, ast.Name):
                            exports[target.id] = value
                        else:
                            invalid.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))
                else:
                    
                    for n in ast.walk(stmt):
                        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
                            invalid.add(n.id)
                        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            invalid.add(n.name)
                        elif isinstance(n, (ast.Import, ast.ImportFrom)):
                            invalid.update(a.asname or a.name.split('.')[0] for a in n.names)
            for n in ast.walk(tree):
                if isinstance(n, ast.Global):
                    invalid.update(n.names)
            for name in invalid:
                exports[name] = EMPTY
            return exports
        except (SyntaxError, UnicodeError, LookupError, RecursionError, ValueError):
            self.boundary(path, 'Indexed module could not be parsed')
            return {}
        finally:
            self.loading.remove(path)

    def definition(self, symbol):
        path, name = symbol[len('@package:'):].rsplit('#', 1)
        exports = self.exports(path)
        if exports.get(name) and symbol in exports[name].names:
            return path, self.cache[path][1].get(name), exports
        return path, None, exports
