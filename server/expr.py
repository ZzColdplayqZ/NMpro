"""告警表达式：解析并计算 ``cpu > 80 and mem > 85`` 这类条件。

只支持监控需要的语法子集，不使用 ``eval``，因此运维人员在页面上随手写的
表达式不会带来执行任意代码的风险。支持：

* 比较：``> >= < <= == !=``（``=`` 等价于 ``==``）
* 逻辑：``and or not``（也接受 ``&& || !``）
* 算术：``+ - * / %`` 与括号
* 数值函数：``min max abs round``
* 文本函数：``contains icontains startswith endswith lower upper len``
  （日志告警靠它们匹配内容，例如 ``contains(Message, 'Failed password')``；
  ``icontains`` 忽略大小写，``len`` 返回文本长度，可参与数值比较）
* 变量：``cpu``、``mem``、``online`` 等（由指标模板里的变量名定义）。变量名允许
  带点，所以还能这样写：

  * ``cpu`` —— 当前这台设备自己的值，两类设备一起判定；
  * ``server.cpu`` / ``net.cpu`` —— 限定设备类型，只有那一类设备有值，
    类型对不上的一轮直接跳过（不会当成 0）；
  * ``server.10.20.1.8.cpu`` / ``net.10.20.1.5.online`` —— 前缀和变量之间写设备
    IP，取指定那一台设备的值，跟当前判定的是哪台设备无关。

  变量在当前上下文里没有值时 :func:`evaluate` 抛 :class:`ExprError`，调用方据此
  跳过本轮判断，而不是误判成 0。

用法::

    ok, error, variables = check("cpu > 80 and mem > 85")
    ast = compile_expr("cpu > 80")
    fire = evaluate(ast, {"cpu": 91.2})
"""

from __future__ import annotations

import re

__all__ = [
    "ExprError", "compile_expr", "evaluate", "variables", "check",
    "extract_threshold", "render",
]

_TOKEN_RE = re.compile(
    r"""
    \s*(?:
        (?P<number>\d+\.\d*|\.\d+|\d+)
      | (?P<name>[A-Za-z_\u4e00-\u9fa5][A-Za-z0-9_\u4e00-\u9fa5]*
                 (?:\.[A-Za-z0-9_\u4e00-\u9fa5]+)*)
      | (?P<string>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")
      | (?P<op>>=|<=|==|!=|&&|\|\||[-+*/%(),<>=!])
    )
    """,
    re.VERBOSE,
)

_FUNCS = {"min": min, "max": max, "abs": abs, "round": round}


def _text(value) -> str:
    """把任意取值转成文本，供下面的文本函数使用（同一套 g 格式，跟模板渲染一致）。"""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, float):
        return f"{value:g}"
    return str(value)


# 文本函数：参数不强制转数字，返回值既可以是布尔（用于判定）也可以是文本
_STR_FUNCS = {
    "contains": lambda a, b: _text(b) in _text(a),
    "icontains": lambda a, b: _text(b).lower() in _text(a).lower(),
    "startswith": lambda a, b: _text(a).startswith(_text(b)),
    "endswith": lambda a, b: _text(a).endswith(_text(b)),
    "lower": lambda a: _text(a).lower(),
    "upper": lambda a: _text(a).upper(),
    "len": lambda a: float(len(_text(a))),
}
_FUNC_ARITY = {
    "min": (1, None), "max": (1, None), "abs": (1, 1), "round": (1, 2),
    "contains": (2, 2), "icontains": (2, 2), "startswith": (2, 2),
    "endswith": (2, 2), "lower": (1, 1), "upper": (1, 1), "len": (1, 1),
}
# 占位符名字里嵌变量的最大层数：{server.{ip}.cpu} 算一层，留点余量够用，
# 也挡住手滑写出的无限套娃（{a.{b.{c.{d}}}}）
_MAX_NEST = 3
_KEYWORDS = {"and", "or", "not", "true", "false"}
_COMPARE = {"=": "==", "==": "==", "!=": "!=",
            ">": ">", ">=": ">=", "<": "<", "<=": "<="}


class ExprError(ValueError):
    """表达式语法错误。"""


def _tokenize(text: str) -> list:
    tokens, pos = [], 0
    while pos < len(text):
        if text[pos].isspace():
            pos += 1
            continue
        match = _TOKEN_RE.match(text, pos)
        if not match or match.end() == pos:
            raise ExprError(f"无法识别的字符 {text[pos]!r}（位置 {pos}）")
        pos = match.end()
        if match.group("number"):
            tokens.append(("number", float(match.group("number"))))
        elif match.group("string"):
            tokens.append(("string", match.group("string")[1:-1]))
        elif match.group("name"):
            word = match.group("name")
            if word in _KEYWORDS:
                tokens.append(("op", {"and": "and", "or": "or", "not": "not",
                                      "true": "true", "false": "false"}[word]))
            else:
                tokens.append(("name", word))
        else:
            raw = match.group("op")
            if raw in _KEYWORDS:  # 不太可能出现，留个兜底
                tokens.append(("op", raw))
            else:
                tokens.append(("op", {"&&": "and", "||": "or", "!": "not"}.get(raw, raw)))
    return tokens


class _Parser:
    def __init__(self, tokens: list):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def next(self):
        token = self.peek()
        self.pos += 1
        return token

    def expect(self, kind, value=None):
        token = self.next()
        if token[0] != kind or (value is not None and token[1] != value):
            raise ExprError(f"语法错误：期望 {value or kind}，实际是 {token[1]!r}")
        return token

    # ---------------- 文法 ----------------
    def parse(self):
        if not self.tokens:
            raise ExprError("表达式为空")
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise ExprError(f"表达式结尾有多余内容：{self.peek()[1]!r}")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() == ("op", "or"):
            self.next()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() == ("op", "and"):
            self.next()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek() == ("op", "not"):
            self.next()
            return ("not", self.parse_not())
        return self.parse_compare()

    def parse_compare(self):
        node = self.parse_sum()
        kind, value = self.peek()
        if kind == "op" and value in _COMPARE:
            self.next()
            return ("cmp", _COMPARE[value], node, self.parse_sum())
        return node

    def parse_sum(self):
        node = self.parse_term()
        while True:
            kind, value = self.peek()
            if kind == "op" and value in ("+", "-"):
                self.next()
                node = (value, node, self.parse_term())
            else:
                return node

    def parse_term(self):
        node = self.parse_unary()
        while True:
            kind, value = self.peek()
            if kind == "op" and value in ("*", "/", "%"):
                self.next()
                node = (value, node, self.parse_unary())
            else:
                return node

    def parse_unary(self):
        kind, value = self.peek()
        if kind == "op" and value in ("-", "+"):
            self.next()
            operand = self.parse_unary()
            return ("neg", operand) if value == "-" else operand
        return self.parse_atom()

    def parse_atom(self):
        kind, value = self.next()
        if kind == "number":
            return ("num", value)
        if kind == "string":
            return ("str", value)
        if kind == "op" and value == "(":
            node = self.parse_or()
            self.expect("op", ")")
            return node
        if kind == "op" and value in ("true", "false"):
            return ("num", 1.0 if value == "true" else 0.0)
        if kind == "name":
            if self.peek() == ("op", "("):
                self.next()
                args = []
                if self.peek() != ("op", ")"):
                    args.append(self.parse_or())
                    while self.peek() == ("op", ","):
                        self.next()
                        args.append(self.parse_or())
                self.expect("op", ")")
                if value not in _FUNCS and value not in _STR_FUNCS:
                    raise ExprError(f"不支持的函数 {value}()")
                low, high = _FUNC_ARITY[value]
                if len(args) < low or (high is not None and len(args) > high):
                    raise ExprError(f"函数 {value}() 的参数个数不对")
                return ("call", value, args)
            return ("var", value)
        raise ExprError(f"语法错误：意外的 {value!r}（位置 {self.pos - 1}）")


def compile_expr(text: str):
    """把表达式编译成语法树，语法错误时抛 :class:`ExprError`。"""
    text = (text or "").strip()
    if not text:
        raise ExprError("表达式为空")
    return _Parser(_tokenize(text)).parse()


def _collect(node, names: set, has_cmp: list) -> None:
    kind = node[0]
    if kind == "var":
        names.add(node[1])
    elif kind == "call":
        for arg in node[2]:
            _collect(arg, names, has_cmp)
    elif kind == "cmp":
        has_cmp.append(node)
        _collect(node[2], names, has_cmp)
        _collect(node[3], names, has_cmp)
    elif kind in ("and", "or"):
        _collect(node[1], names, has_cmp)
        _collect(node[2], names, has_cmp)
    elif kind == "not":
        _collect(node[1], names, has_cmp)
    elif kind in ("+", "-", "*", "/", "%"):
        _collect(node[1], names, has_cmp)
        _collect(node[2], names, has_cmp)
    elif kind == "neg":
        _collect(node[1], names, has_cmp)


def variables(text_or_ast) -> set:
    """表达式里引用到的变量名集合。"""
    ast = compile_expr(text_or_ast) if isinstance(text_or_ast, str) else text_or_ast
    names: set = set()
    _collect(ast, names, [])
    return names


def extract_threshold(text_or_ast):
    """从表达式里挑一个"阈值"数字，用于 ``{threshold}`` 模板占位符。"""
    ast = compile_expr(text_or_ast) if isinstance(text_or_ast, str) else text_or_ast
    found: list = []
    _collect(ast, set(), found)

    def right_number(node):
        if node[0] == "num":
            return node[1]
        if node[0] == "neg":
            inner = right_number(node[1])
            return -inner if inner is not None else None
        return None

    for node in found:
        value = right_number(node[3])
        if value is not None:
            return value
        value = right_number(node[2])
        if value is not None:
            return value
    return None


def check(text: str) -> tuple[bool, str, list]:
    """校验表达式，返回 ``(是否合法, 错误信息, 变量名列表)``。"""
    try:
        ast = compile_expr(text)
    except ExprError as exc:
        return False, str(exc), []
    except Exception as exc:  # 兜底，绝不让页面因表达式崩掉
        return False, f"表达式解析失败：{exc}", []
    return True, "", sorted(variables(ast))


def _number(value, name: str) -> float:
    if value is None:
        raise ExprError(f"变量 {name} 没有可用数据")
    if isinstance(value, bool):
        return 1.0 if value else 0.0
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        raise ExprError(f"变量 {name} 的值 {value!r} 不是数字")


def evaluate(text_or_ast, values: dict) -> bool:
    """按变量取值计算表达式，返回布尔结果。

    变量缺失（设备刚加入还没采到数据）会抛 :class:`ExprError`，调用方可以
    据此跳过本轮判断，而不是误判成告警。
    """
    ast = compile_expr(text_or_ast) if isinstance(text_or_ast, str) else text_or_ast
    return bool(_eval(ast, values))


def _eval(node, values: dict):
    kind = node[0]
    if kind == "num":
        return node[1]
    if kind == "str":
        return node[1]
    if kind == "var":
        name = node[1]
        if name == "true":
            return 1.0
        if name == "false":
            return 0.0
        if name not in values:
            raise ExprError(f"变量 {name} 没有可用数据")
        return values[name]
    if kind == "neg":
        return -_number(_eval(node[1], values), "-")
    if kind == "not":
        return not bool(_eval(node[1], values))
    if kind == "and":
        return bool(_eval(node[1], values)) and bool(_eval(node[2], values))
    if kind == "or":
        return bool(_eval(node[1], values)) or bool(_eval(node[2], values))
    if kind == "cmp":
        op, left, right = node[1], _eval(node[2], values), _eval(node[3], values)
        if op in ("==", "!="):
            equal = _comparable(left) == _comparable(right)
            return equal if op == "==" else not equal
        left_n, right_n = _number(left, "左值"), _number(right, "右值")
        if op == ">":
            return left_n > right_n
        if op == ">=":
            return left_n >= right_n
        if op == "<":
            return left_n < right_n
        return left_n <= right_n
    if kind == "call":
        name = node[1]
        # 文本函数按原样取值（含字符串），数值函数照旧强制转数字
        if name in _STR_FUNCS:
            args = [_eval(arg, values) for arg in node[2]]
            if not args:
                raise ExprError(f"函数 {name}() 缺少参数")
            return _STR_FUNCS[name](*args)
        func = _FUNCS[name]
        args = [_number(_eval(arg, values), name) for arg in node[2]]
        if not args:
            raise ExprError(f"函数 {name}() 缺少参数")
        return func(*args)
    if kind in ("+", "-", "*", "/", "%"):
        left = _number(_eval(node[1], values), "左值")
        right = _number(_eval(node[2], values), "右值")
        if kind == "+":
            return left + right
        if kind == "-":
            return left - right
        if kind == "*":
            return left * right
        if kind == "/":
            if right == 0:
                raise ExprError("除数不能为 0")
            return left / right
        if right == 0:
            raise ExprError("取余的除数不能为 0")
        return left % right
    raise ExprError(f"未知的表达式节点 {kind}")


def _comparable(value):
    if isinstance(value, str):
        return value
    try:
        return float(value)
    except (TypeError, ValueError):
        return value


def _brace_end(text: str, start: int) -> int:
    """从 ``start``（指向 ``{``）找配对的 ``}``，支持嵌套；没配对返回 -1。"""
    depth = 0
    for pos in range(start, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return pos
    return -1


def render(template: str, values: dict, blank_prefixes=()) -> str:
    """把告警内容模板里的 ``{变量}`` 占位符替换成实际值。

    支持 ``{device} {metric} {value} {threshold} {time}`` 与任意指标变量名。

    占位符**名字里还能再嵌变量**：``{server.{ip}.cpu}`` 先把 ``{ip}`` 换成本次
    触发的那台设备的 IP，再拼成 ``server.<ip>.cpu`` 去取值——``{ip}`` 指的就是
    发生事件的这台设备，所以整条最终落到它的 CPU 利用率上（表达式里写死的
    ``server.10.20.1.8.cpu`` 是同一个写法的固定版）。

    ``blank_prefixes`` 是"留白前缀"：``net.cpu`` / ``server.cpu`` 这类带命名
    空间的变量如果当前上下文里没有值（比如服务器告警里写了 ``{net.cpu}``），
    而它的前缀在名单里，就替换成空串——这样同一份模板可以两类设备的变量
    一起写，用不上的那一类自然留白，而不是把 ``{net.cpu}`` 原样发出去。
    """
    import time as _time

    def lookup(name: str) -> str:
        key = name.strip()
        if key == "time":
            return _time.strftime("%Y-%m-%d %H:%M:%S")
        if key not in values:
            for prefix in blank_prefixes:
                if key.startswith(prefix):
                    return ""
            return "{%s}" % name
        value = values[key]
        if isinstance(value, float):
            return f"{value:g}"
        return str(value)

    def expand(text: str, depth: int) -> str:
        out, pos = [], 0
        while pos < len(text):
            if text[pos] != "{":
                out.append(text[pos])
                pos += 1
                continue
            end = _brace_end(text, pos)
            if end < 0:  # 没配对的花括号按普通字符留着，跟改前一样
                out.append(text[pos])
                pos += 1
                continue
            name = text[pos + 1:end]
            if depth < _MAX_NEST and "{" in name:
                # 只展开"名字"里嵌的变量，取值得到的文本直接落进结果、不再扫一遍，
                # 免得设备名 / 指标值里正好带花括号又被当成占位符展开
                name = expand(name, depth + 1)
            out.append(lookup(name))
            pos = end + 1
        return "".join(out)

    return expand(template or "", 0)
