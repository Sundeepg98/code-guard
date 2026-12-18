#!/usr/bin/env python3
"""Add or remove the code-guard hooks in a Claude Code settings file, keeping everything else in it.

  merge-settings.py install SETTINGS SNIPPET [DEST] [--root DIR] [--perl PERL] [--dry-run]
  merge-settings.py uninstall SETTINGS [--dry-run]
  merge-settings.py render SNIPPET [DEST] [--root DIR] [--perl PERL]

SNIPPET (settings.snippet.json) is a template: its hook commands hold the placeholders @GUARD_DIR@ (the
guard folder), @ROOT@ (the folder the guard acts in) and @PERL@ (the perl that runs the guard). DEST is
the guard folder (default ~/.claude/code-guard) and --root the other (default ~/Code); both are made
absolute first, and may hold only letters, digits, . _ - and /. --perl is the absolute path, of the same
characters, of a file named perl or perl5.34 and the like (default /usr/bin/perl; install.sh gives the
perl it found). render prints the snippet with the three filled in, by plain text substitution, and
writes nothing. Each mode that renders first checks the options in the code-guard commands: a name
code-guard does not know, or a word that is no --NAME VALUE, stops it.

install first removes any code-guard hooks already there (so a reinstall never runs the guard twice
for one call), then appends the snippet's hook groups with the guard folder set to DEST, the root
folder set to DIR and the perl set to PERL. Before writing, it copies SETTINGS to
SETTINGS.code-guard-backup-YYYYmmdd-HHMMSS (a -N suffix is added rather than overwrite an older
backup). A symlinked SETTINGS is followed: the file it points to is changed and the link is kept.
--dry-run prints the result and writes nothing."""
import json, os, re, shlex, shutil, sys, time

PLACEHOLDER_DEST = '@GUARD_DIR@'
PLACEHOLDER_ROOT = '@ROOT@'
PLACEHOLDER_PERL = '@PERL@'
DEFAULT_DEST = '~/.claude/code-guard'
DEFAULT_ROOT = '~/Code'
DEFAULT_PERL = '/usr/bin/perl'
SAFE_PATH = re.compile(r'^/[A-Za-z0-9._/-]+$')   # the paths go into shell command strings unquoted
PERL_PATH = re.compile(r'^/(?:[A-Za-z0-9._-]+/)*perl[A-Za-z0-9._-]*$')   # the same characters, and a file named perl... (GUARD_RUN finds the commands by it)
# Every option code-guard reads (code-guard-main.pl holds the same list as %OPT_KNOWN, and the self-test compares the two).
KNOWN_OPTIONS = ('root', 'state', 'guard-dir', 'ttl-hours', 'state-minutes', 'allow-refresh', 'local-mcp', 'main-stop', 'max-out-kb', 'wf-many',
                 'held-grants', 'held-minutes', 'clones', 'git', 'rule1-secs', 'probe-secs', 'clone-birth', 'presence', 'probe-lib')
GUARD_RUN = re.compile(r'\bperl[\w.-]*\s+"?[^"\s;]*code-guard\.pl"?\s+([A-Za-z]+)([^;]*)')   # PERL ".../code-guard.pl" MODE OPTIONS, up to the end of that command


def option_problems(text):
    """The words in the code-guard commands of a rendered snippet that are not --NAME VALUE with a NAME code-guard knows
    (a misspelt name, --name=value, a stray word, a name with no value). The launcher would ignore them without a word."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    hooks = data.get('hooks') if isinstance(data, dict) else None
    bad = []
    for groups in (hooks.values() if isinstance(hooks, dict) else []):
        for group in (groups if isinstance(groups, list) else []):
            for hook in ((group.get('hooks') or []) if isinstance(group, dict) else []):
                command = str(hook.get('command', '')) if isinstance(hook, dict) else ''
                for m in GUARD_RUN.finditer(command):
                    try:
                        words = shlex.split(m.group(2))
                    except ValueError:
                        bad.append(m.group(2).strip())
                        continue
                    i = 0
                    while i < len(words):
                        w = words[i]
                        if re.fullmatch(r'--[A-Za-z0-9_-]+', w):
                            if w[2:].replace('_', '-') not in KNOWN_OPTIONS:
                                bad.append(w)
                            elif i + 1 >= len(words):
                                bad.append(w + ' (no value)')
                            i += 2
                        else:
                            bad.append(w)
                            i += 1
    return sorted(set(bad))


def load(path):
    """The settings file as an object ({} when it is missing or empty). A UTF-8 byte-order mark at its start, which Windows
    editors write, is read past; a file that can't be read as JSON stops the run with the reason, before anything is written."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding='utf-8-sig') as f:
            text = f.read()
        data = json.loads(text) if text.strip() else {}
    except (OSError, ValueError) as e:   # unreadable, not UTF-8, or not JSON (UnicodeDecodeError and JSONDecodeError are ValueErrors)
        sys.exit('%s cannot be read as JSON (%s); not changing it' % (path, e))
    if not isinstance(data, dict):
        sys.exit('%s is not a JSON object; not changing it' % path)
    return data


def render(text, dest, root, perl=DEFAULT_PERL):
    """The snippet text with the guard folder, the root and the perl filled in: plain text substitution, nothing else in it changes."""
    dest = os.path.realpath(os.path.expanduser(dest))
    root = os.path.realpath(os.path.expanduser(root))
    for name, p in (('DEST', dest), ('--root', root)):
        if not SAFE_PATH.match(p):
            sys.exit('%s %r has characters the hook commands cannot carry (use letters, digits, . _ - and /)' % (name, p))
    if not PERL_PATH.match(perl):
        sys.exit('--perl %r must be the absolute path of a file named perl (or perl5.34 and the like) whose path holds only letters, digits, . _ - and /: it goes into the hook commands unquoted' % perl)
    for ph in (PLACEHOLDER_DEST, PLACEHOLDER_ROOT, PLACEHOLDER_PERL):
        if ph not in text:
            sys.exit('the snippet has no %s placeholder: it must be the template that ships with code-guard, not a copy with the paths already filled in' % ph)
    out = text.replace(PLACEHOLDER_DEST, dest).replace(PLACEHOLDER_ROOT, root).replace(PLACEHOLDER_PERL, perl)
    bad = option_problems(out)
    if bad:
        sys.exit('the code-guard commands in the snippet have words code-guard does not take as options: %s. Each option is --NAME VALUE, '
                 'with a NAME listed in INSTALL.md under Options; nothing was written' % ', '.join(repr(b) for b in bad))
    return out


def read_snippet(path):
    with open(path, encoding='utf-8', newline='') as f:
        return f.read()


def backup_name(path):
    base = '%s.code-guard-backup-%s' % (path, time.strftime('%Y%m%d-%H%M%S'))
    for k in range(1000):
        name = base if k == 0 else '%s-%d' % (base, k)
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        os.close(fd)
        return name
    sys.exit('could not pick a free backup name next to %s' % path)


def save(path, data, dry):
    out = json.dumps(data, indent=2, ensure_ascii=False) + '\n'
    if dry:
        sys.stdout.write(out)
        return None
    backup = None
    if os.path.exists(path):
        backup = backup_name(path)
        shutil.copy2(path, backup)
    tmp = '%s.code-guard-tmp-%d' % (path, os.getpid())
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(out)
    if os.path.exists(path):
        shutil.copymode(path, tmp)
    else:
        os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return backup


def is_guard(hook):
    if not isinstance(hook, dict):
        return False
    words = [str(hook.get('command', ''))] + [str(a) for a in (hook.get('args') or [])]
    return any('code-guard.pl' in w for w in words)


def strip(st):
    hooks = st.get('hooks')
    if not isinstance(hooks, dict):
        return 0
    removed = 0
    for event in list(hooks):
        groups = hooks[event]
        if not isinstance(groups, list):
            continue
        keep = []
        for g in groups:
            hs = g.get('hooks', []) if isinstance(g, dict) else []
            kept = [h for h in hs if not is_guard(h)]
            removed += len(hs) - len(kept)
            if kept or not hs:
                keep.append(dict(g, hooks=kept) if len(kept) != len(hs) else g)
        if keep:
            hooks[event] = keep
        else:
            del hooks[event]
    if removed and not hooks:
        del st['hooks']
    return removed


def take(argv, name, default):
    """The value after the option NAME in argv, both taken out of it; default when NAME is not there."""
    if name not in argv:
        return default
    i = argv.index(name)
    if i + 1 >= len(argv):
        sys.exit(__doc__)
    value = argv[i + 1]
    del argv[i:i + 2]
    return value


def main():
    argv = sys.argv[1:]
    dry = '--dry-run' in argv
    argv = [a for a in argv if a != '--dry-run']
    root = take(argv, '--root', DEFAULT_ROOT)
    perl = take(argv, '--perl', DEFAULT_PERL)
    sizes = {'install': (3, 4), 'uninstall': (2, 2), 'render': (2, 3)}   # the mode and its arguments
    if not argv or argv[0] not in sizes or not sizes[argv[0]][0] <= len(argv) <= sizes[argv[0]][1]:
        sys.exit(__doc__)
    mode = argv[0]
    if mode == 'render':
        out = render(read_snippet(argv[1]), argv[2] if len(argv) > 2 else DEFAULT_DEST, root, perl)
        sys.stdout.buffer.write(out.encode('utf-8'))
        return
    settings = os.path.realpath(os.path.expanduser(argv[1]))
    st = load(settings)
    removed = strip(st)
    added = 0
    if mode == 'install':
        dest = argv[3] if len(argv) > 3 else DEFAULT_DEST
        snip = json.loads(render(read_snippet(argv[2]), dest, root, perl))
        hooks = st.setdefault('hooks', {})
        if not isinstance(hooks, dict):
            sys.exit('"hooks" in %s is not an object; not changing it' % settings)
        for event, groups in snip['hooks'].items():
            hooks.setdefault(event, []).extend(groups)
            added += len(groups)
    if st.get('disableAllHooks') is True:
        print('note: %s sets "disableAllHooks": true, so no hooks from it run until that is removed' % settings)
    backup = save(settings, st, dry)
    print('%s%s: removed %d code-guard hook(s), added %d hook group(s)%s' % (
        '(dry run) ' if dry else '', settings, removed, added, ('; backup: ' + backup) if backup else ''))
    if mode == 'install':
        print('the hooks run the guard in %s with %s and act in sessions under %s' % (
            os.path.realpath(os.path.expanduser(dest)), perl, os.path.realpath(os.path.expanduser(root))))
    if not dry and mode == 'uninstall':
        print('Restart running Claude Code sessions: a hook removed from settings is not guaranteed to leave a running session.')


if __name__ == '__main__':
    main()
