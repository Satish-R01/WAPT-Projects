"""Harmless test payloads. Command payloads only use echo and sleep. SSTI payloads only do maths.
No payload reads files, opens shells or calls out to the internet."""
import random
import string

SEPARATORS = [  # (name, template) - {cmd} is replaced
    ("semicolon", ";{cmd}"),
    ("and", "&&{cmd}"),
    ("pipe", "|{cmd}"),
    ("or", "||{cmd}"),
    ("newline", "\n{cmd}"),
    ("subshell", "$({cmd})"),
    ("backtick", "`{cmd}`"),
]


def marker():
    a = "".join(random.choice(string.ascii_uppercase) for _ in range(5))
    b = "".join(random.choice(string.ascii_uppercase) for _ in range(5))
    return a, b


def echo_payloads(base_value):
    """echo A''B prints AB in a shell. If the page shows AB but not A''B, the shell ran it."""
    out = []
    for name, tpl in SEPARATORS:
        a, b = marker()
        out.append({"name": name, "value": base_value + tpl.format(cmd="echo %s''%s" % (a, b)), "expect": a + b,
                    "literal": "%s''%s" % (a, b)})
    return out


def sleep_payloads(base_value, seconds):
    return [{"name": name, "value": base_value + tpl.format(cmd="sleep %s" % seconds),
             "zero": base_value + tpl.format(cmd="sleep 0")} for name, tpl in SEPARATORS]


# (engine guess, payload, expected output)
SSTI_PROBES = [
    ("Jinja2/Twig", "{{%d*%d}}", None),
    ("Freemarker/Thymeleaf/JSP EL", "${%d*%d}", None),
    ("ERB/EJS", "<%%= %d*%d %%>", None),
    ("Pug/Ruby", "#{%d*%d}", None),
]
FINGERPRINT = [  # after a {{ }} hit: Jinja2 repeats strings, Twig multiplies
    ("{{7*'7'}}", "7777777", "Jinja2"),
    ("{{7*'7'}}", "49", "Twig"),
]
POLYGLOT = "${{<%[%'\"}}%\\."
ENGINE_ERRORS = {
    "jinja2": "Jinja2", "TemplateSyntaxError": "Jinja2", "twig": "Twig", "freemarker": "Freemarker",
    "erb": "ERB", "velocity": "Velocity", "mako": "Mako", "thymeleaf": "Thymeleaf",
}


def numbers():
    return random.randint(1000, 9999), random.randint(1000, 9999)
