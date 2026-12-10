import ast

class NotLiteral(ValueError):
    pass

def fold_text(node, bindings, builtin_names, limit, tick):

    remaining = min(limit, 4096)
    reconstructed = False

    def checked(value):
        if type(value) in (str, bytes):
            if len(value) > limit:
                raise NotLiteral()
        elif type(value) is int:
            if value.bit_length() > 256:
                raise NotLiteral()
        elif type(value) in (list, tuple):
            if len(value) > min(limit, 4096):
                raise NotLiteral()
        else:
            raise NotLiteral()
        return value

    def walk(n, local, depth=0):
        nonlocal remaining, reconstructed
        tick()
        remaining -= 1
        if remaining < 0 or depth > 32:
            raise NotLiteral()
        visit = lambda x: walk(x, local, depth + 1)
        if isinstance(n, ast.Constant):
            return checked(n.value)
        if isinstance(n, ast.Name):
            if n.id not in local:
                raise NotLiteral()
            return checked(local[n.id])
        if isinstance(n, (ast.List, ast.Tuple)):
            if len(n.elts) > min(limit, 4096):
                raise NotLiteral()
            return tuple(visit(x) for x in n.elts)
        if isinstance(n, ast.BinOp):
            a, b = visit(n.left), visit(n.right)
            if type(a) is int and type(b) is int:
                if isinstance(n.op, ast.BitXor):
                    return checked(a ^ b)
                if isinstance(n.op, ast.Add):
                    return checked(a + b)
                if isinstance(n.op, ast.Sub):
                    return checked(a - b)
            if isinstance(n.op, ast.Add) and type(a) is type(b) and type(a) in (str, bytes) and len(a) + len(b) <= limit:
                return a + b
            raise NotLiteral()
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
            a = visit(n.operand)
            if type(a) is int:
                return checked(-a)
            raise NotLiteral()
        if isinstance(n, (ast.ListComp, ast.GeneratorExp)) and len(n.generators) == 1:
            gen = n.generators[0]
            if gen.is_async or gen.ifs or not isinstance(gen.target, ast.Name):
                raise NotLiteral()
            sequence = visit(gen.iter)
            if type(sequence) not in (str, bytes, tuple, list):
                raise NotLiteral()
            if len(sequence) > remaining:
                raise NotLiteral()
            return tuple(walk(n.elt, {**local, gen.target.id: x}, depth + 1) for x in sequence)
        if isinstance(n, ast.Call) and not n.keywords:
            dotted = ast.unparse(n.func)
            name = builtin_names.get(dotted)
            
            root = n.func
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in local:
                name = None
            if name in {'chr', 'ord'} and len(n.args) == 1:
                arg = visit(n.args[0])
                if name == 'chr' and type(arg) is int and 0 <= arg <= 0x10ffff:
                    reconstructed = True
                    return chr(arg)
                if name == 'ord' and type(arg) in (str, bytes) and len(arg) == 1:
                    return ord(arg)
                raise NotLiteral()
            if name == 'bytes' and len(n.args) == 1:
                arg = visit(n.args[0])
                if type(arg) not in (tuple, list) or not all(type(x) is int and 0 <= x <= 255 for x in arg):
                    raise NotLiteral()
                reconstructed = True
                return checked(bytes(arg))
            if isinstance(n.func, ast.Attribute):
                receiver = visit(n.func.value)
                if n.func.attr == 'join' and type(receiver) in (str, bytes) and len(n.args) == 1:
                    items = visit(n.args[0])
                    if type(items) not in (list, tuple) or not all(type(x) is type(receiver) for x in items):
                        raise NotLiteral()
                    if sum(map(len, items)) + len(receiver) * max(0, len(items) - 1) > limit:
                        raise NotLiteral()
                    return receiver.join(items)
                if n.func.attr == 'decode' and type(receiver) is bytes and len(n.args) <= 1:
                    encoding = visit(n.args[0]) if n.args else 'utf-8'
                    if encoding not in ('utf-8', 'ascii', 'latin-1'):
                        raise NotLiteral()
                    return checked(receiver.decode(encoding))
        raise NotLiteral()

    try:
        value = walk(node, bindings)
        return (value, reconstructed) if type(value) in (str, bytes) else None
    except (NotLiteral, TypeError, UnicodeError, OverflowError):
        return None
