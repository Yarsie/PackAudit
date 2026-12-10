import shlex
import re

def reverse_shell(command):
    
    if not isinstance(command, str) or len(command) > 65536:
        return False
    
    for _ in range(3):
        try:
            tokens = shlex.split(command)
        except ValueError:
            return False
        if len(tokens) == 3 and tokens[0].rsplit('/', 1)[-1] in {'bash', 'sh', 'dash', 'zsh', 'ksh'} and tokens[1] == '-c':
            command = tokens[2]
        else:
            break
    return bool(re.fullmatch(
        r'\s*(?:/(?:usr/)?bin/)?(?:bash|sh|dash|zsh|ksh)\s+-i\s+'
        r'(?:>&\s*|>\s*)/dev/tcp/[A-Za-z0-9._:-]+/[0-9]{1,5}\s+'
        r'(?:0?<&1|0?<&\s*1)(?:\s+2>&1)?\s*', command))

def environment_to_http(command):

    marker = 'PACKAUDIT_SUB_'
    if not isinstance(command, str) or marker in command or '\0' in command:
        return False
    output, substitutions = [], []
    quote, index = None, 0
    while index < len(command):
        char = command[index]
        if char == '\\' and quote != "'" and index + 1 < len(command):
            output.append(command[index:index+2]); index += 2; continue
        if char in ('"', "'"):
            if quote == char:
                quote = None
            elif quote is None:
                quote = char
            output.append(char); index += 1; continue
        if quote != "'" and command.startswith('$(', index):
            end = command.find(')', index+2)
            if end < 0:
                return False
            expression = command[index+2:end]
            if any(c in expression for c in '();&`$'):
                return False
            try:
                pipe = [shlex.split(part) for part in expression.split('|')]
            except ValueError:
                return False
            source = bool(pipe and pipe[0] in (['env'], ['printenv']))
            if len(pipe) > 2 or len(pipe) == 2 and pipe[1] not in (['base64'], ['base64', '-w', '0'], ['base64', '-w0']):
                source = False
            tag = marker + str(len(substitutions))
            substitutions.append((tag, source)); output.append(tag)
            index = end + 1; continue
        output.append(char); index += 1
    if quote is not None:
        return False
    try:
        lexer = shlex.shlex(''.join(output), posix=True, punctuation_chars='|;&<>')
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return False
    if not tokens or tokens[0] not in {'curl', 'wget', '/usr/bin/curl', '/usr/bin/wget'}:
        return False
    
    urls, bodies, i = [], [], 1
    while i < len(tokens):
        token = tokens[i]
        if tokens[0].endswith('curl') and token in {'-d', '--data', '--data-raw', '--data-binary', '--data-urlencode'}:
            if i + 1 >= len(tokens):
                return False
            body = tokens[i+1]
            
            if token == '--data-raw' or not body.startswith('@'):
                bodies.append(body)
            i += 2; continue
        if token in {'-s', '-S', '-L', '-k', '-f', '-q', '--silent', '--location', '--insecure', '--quiet'}:
            i += 1; continue
        if token.startswith(('https://', 'http://')):
            urls.append(token); i += 1; continue
        return False
    return bool(urls) and any(source and tag in operand for tag, source in substitutions for operand in urls + bodies)
