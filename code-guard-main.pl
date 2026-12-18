# code-guard-main.pl -- loaded by code-guard.pl (the launcher). Core Perl modules only.
# Enforces, for Claude Code sessions under --root:
#   Rule set 1, external calls: classify each call; deny a call that a local clone can answer (a block for a pinned SHA, a hint for a name or a
#     clone); hint once on an exact repeat of a call, or of one still running, in this session and then let it through; record every call in a per-session
#     ledger and save its output; nudge once per session when the main thread's final reply doesn't list real calls. These waste rules fail open: when the
#     guard's own lock, ledger or state fails, errors.log gets a line and the call goes through.
#   Rule set 2, workflows: one Workflow at a time; no TaskStop on a running workflow unless the user's latest message is a plain
#     go-ahead right after the stop line (a stop word in a message does not count); no resumeFromRunId; a hint, once, on an identical relaunch of a stopped run that has
#     finished agents (proxy); an advisory note for the judgment rule (proxy, never blocks).
package CodeGuard;
use strict; use warnings;
use feature 'fc';
use JSON::PP ();
use Time::HiRes ();
sub sha1_hex { require Digest::SHA; my $s = join('', map { $_ // '' } @_); utf8::encode($s) if utf8::is_utf8($s); return Digest::SHA::sha1_hex($s) }
sub LOCK_EX () { 2 }
sub LOCK_NB () { 4 }
sub strftime { my ($fmt, @t) = @_; my %v = (Y => $t[5] + 1900, m => sprintf('%02d', $t[4] + 1), d => sprintf('%02d', $t[3]), H => sprintf('%02d', $t[2]), M => sprintf('%02d', $t[1]), S => sprintf('%02d', $t[0])); $fmt =~ s/%([YmdHMS])/$v{$1}/g; return $fmt }

our (%O, $MODE, $RAW, $IN, $J, %LOG, @LOGX, $T0, $REPLAY, $NOW);   # @LOGX: rows about state a hook settled on its way (a prompt's verdict, the end of a call that ran in the background), logged before its own row

sub tin { my $t = ref $_[0] eq 'HASH' ? $_[0]{tool_input} : undef; return ref $t eq 'HASH' ? $t : {} }   # tool_input as a hash, whatever the hook was sent
sub tin_kind {   # what tool_input is when it is present and not an object: 'an array', 'a string', 'a number', 'true' or 'something else'; '' when the rules can read it (an object) or it counts as {} (null, missing, 0, false, "")
  my $t = ref $_[0] eq 'HASH' ? $_[0]{tool_input} : undef;
  return '' if !defined $t || ref $t eq 'HASH';
  return 'an array' if ref $t eq 'ARRAY';
  return ($t ? 'true' : '') if ref $t eq 'JSON::PP::Boolean';
  return 'something else' if ref $t;
  my $num = eval { require B; my $f = B::svref_2object(\$t)->FLAGS; (($f & (B::SVp_IOK() | B::SVp_NOK())) && !($f & B::SVp_POK())) ? 1 : 0 };   # a JSON number, not a string that looks like one
  return $t == 0 ? '' : 'a number' if $num;
  return length $t ? 'a string' : '';
}
sub now { defined $NOW ? $NOW : time }
sub iso { strftime('%Y-%m-%dT%H:%M:%SZ', gmtime(int($_[0] // now()))) }
sub uniq { my %s; grep { !$s{$_}++ } @_ }

# ---------- the OS switch and the path key, the contract of the cross-platform port: code asks cg_os(), not $^O, and compares two paths by their keys ----------
our $OSNAME;   # undef: the system is $^O. A test sets it to force another system, and managed_key for the one path key it makes; nothing else does
sub cg_os {   # 'darwin', 'linux' or 'windows', worked out on every call: msys (the perl of Git Bash), cygwin and MSWin32 are windows; any other system but darwin counts as linux (POSIX tools, and names that differ only in case are different files)
  my $o = $OSNAME // $^O;
  return 'windows' if $o eq 'msys' || $o eq 'cygwin' || $o eq 'MSWin32';
  return $o eq 'darwin' ? 'darwin' : 'linux';
}
sub cg_path_key {   # the form in which two paths are compared: only for comparing, never a path to open or run; undef for no path (undef, '' or a reference), so check it before comparing. Lexical: nothing is looked up and no link is followed, so it comes after real_path, not instead of it. Repeated and trailing separators go (/ and d:/ keep theirs), . and .. resolve (.. stops at the root), and a relative path stays relative ('.' when nothing is left). Case folds on darwin and windows (APFS and NTFS ignore it), never on linux. On windows only, \ separates too, and D:\x, D:/x, d:/x, /d/x (Git Bash), /cygdrive/d/x (Cygwin), \\?\D:\x and \\.\D:\x all give d:/x, D:x (relative to drive D's own folder) gives d:x, and \\server\share\x gives //server/share/x, with .. kept below the share. On darwin and linux \ is part of a name and D: is a name like any other. Self-contained (no options, no other helper), so the launcher can carry a copy
  my $p = shift; return undef unless defined $p && !ref $p && length $p;
  my $os = cg_os(); my ($pre, $unc, $root) = ('', 0, 0);   # $pre: the drive (d:); $unc: the path starts at \\server\share
  if ($os eq 'windows') {
    $p =~ tr{\\}{/};
    $p =~ s{\A//[?.]/unc/}{//}i or $p =~ s{\A//[?.]/(?=[A-Za-z]:)}{};   # \\?\ and \\.\ before a drive or UNC\ name the same file
    if ($p =~ s{\A([A-Za-z]):}{}) { $pre = "$1:" }
    elsif ($p =~ s{\A/(?:cygdrive/)?([A-Za-z])(?=/|\z)}{}) { $pre = "$1:"; $root = 1 }
    elsif ($p =~ m{\A//[^/]}) { $unc = 1 }
  }
  $root = 1 if $p =~ m{\A/};
  my @n;
  for my $c (split m{/+}, $p) {
    next if $c eq '' || $c eq '.';
    if ($c eq '..') { if (@n > ($unc ? 2 : 0) && $n[-1] ne '..') { pop @n } elsif (!$root) { push @n, '..' } next }
    push @n, $c;
  }
  my $k = join('/', @n);
  $k = $unc ? "//$k" : $root ? "$pre/$k" : length($pre . $k) ? $pre . $k : '.';
  return $os eq 'linux' ? $k : fc($k);
}
sub cg_path_walk {   # the path spelled so that the guard can open it and walk it on a system (the second argument, one of cg_os()'s answers, else cg_os()). Only windows changes it: \ separates, \\?\ and \\.\ go, a drive (D:\x, d:/x, /d/x of Git Bash, /cygdrive/d/x) becomes D:/x and \\server\share\x //server/share/x, repeated separators go and so does a .. right after the root (the root is its own parent), and the perls of Git Bash, Cygwin and Windows all open the result; on darwin and linux it is the path itself. Lexical: nothing is looked up, and the other . and .. stay for the walk, which applies each one after any link before it. D:x stays relative to the drive's own folder, a Git Bash path such as /usr/bin stays as it is, and undef is for undef or a reference. Self-contained but for cg_os. cg_path_root gives the root the result starts with
  my ($p, $os) = @_; return undef unless defined $p && !ref $p;
  return $p unless length $p && ($os // cg_os()) eq 'windows';
  $p =~ tr{\\}{/};
  $p =~ s{\A//[?.]/unc/}{//}i or $p =~ s{\A//[?.]/(?=[A-Za-z]:)}{};   # \\?\ and \\.\ before a drive or UNC\ name the same file, as in cg_path_key
  my $r = '';
  if ($p =~ s{\A([A-Za-z]):}{}) {
    my $d = uc($1) . ':';
    if ($p =~ s{\A/+}{}) { $r = "$d/" } else { $p =~ s{/{2,}}{/}g; return "$d$p" }   # D:x: relative to the drive's own folder
  }
  elsif ($p =~ s{\A/(?:cygdrive/)?([A-Za-z])(?:/+|\z)}{}) { $r = uc($1) . ':/' }
  elsif ($p =~ s{\A//([^/]+)(?:/+([^/]*))?/*}{}) { $r = "//$1/" . (defined $2 && length $2 ? "$2/" : '') }
  elsif ($p =~ s{\A/+}{}) { $r = '/' }
  $p =~ s{/{2,}}{/}g;
  if (length $r) { 1 while $p =~ s{\A\.\.(?:/|\z)}{} }
  return $r . $p;
}
sub cg_path_root {   # the root that cg_path_walk's answer for the same path and system starts with, which a walk never climbs above: / on darwin and linux; on windows D:/ (a drive), //server/share/ (UNC) or / (a Git Bash or Cygwin path such as /usr/bin); '' for a relative path (D:x included); undef for undef or a reference
  my ($p, $os) = @_; $os //= cg_os(); my $w = cg_path_walk($p, $os); return undef unless defined $w;
  return $w =~ m{\A/} ? '/' : '' unless $os eq 'windows';
  return $w =~ m{\A([A-Za-z]:/|//[^/]+/(?:[^/]+/)?|/)} ? $1 : '';
}

sub fix_surrogates {   # a \uD800-\uDFFF escape that is not half of a high-low pair becomes \uFFFD: JSON::PP dies on it, and Claude Code passes such text on as typed (an escaped backslash before u is left as it is)
  my $s = shift; return $s unless defined $s && $s =~ /\\u[dD][89a-fA-F]/;
  $s =~ s/(\\\\)|\\u([dD][89abAB][0-9a-fA-F]{2})(\\u[dD][c-fC-F][0-9a-fA-F]{2})?|\\u[dD][c-fC-F][0-9a-fA-F]{2}/defined $1 ? $1 : (defined $2 && defined $3) ? "\\u$2$3" : '\\ufffd'/ge;
  return $s;
}
sub run {
  ($MODE, $RAW, my $opt) = @_;
  %O = (ttl_hours => 24, state_minutes => 10, allow_refresh => 0, local_mcp => 'easel,computer-use', main_stop => 'when-ledger',
        max_out_kb => 512, wf_many => 3, held_grants => 1, held_minutes => 90, %$opt);
  $O{clones} //= "$O{root}/repos/github.com";
  eval { opt_check($opt) };   # a misspelt option is reported, never fatal
  $J = JSON::PP->new->utf8->canonical->allow_nonref;
  $RAW = fix_surrogates($RAW);
  $T0 = Time::HiRes::time(); @LOGX = ();
  return batch_classify() if $MODE eq 'classify';
  return batch_replay() if $MODE eq 'replay';
  if ($MODE eq 'post' || $MODE eq 'postfail') { post_fast(); return finish() }
  $IN = $J->decode($RAW);
  %LOG = (tool => $IN->{tool_name}, agent => $IN->{agent_type});
  my $res;
  if ($MODE eq 'pre') { $res = pre($IN) }
  elsif ($MODE eq 'prompt') { $res = prompt_hook($IN) }
  elsif ($MODE eq 'stop' || $MODE eq 'substop') { $res = stop_hook($IN) }
  else { die "unknown mode '$MODE'\n" }
  emit($res);
  finish();
}
my %OPT_KNOWN = map { $_ => 1 } qw(root state guard_dir ttl_hours state_minutes allow_refresh local_mcp main_stop max_out_kb wf_many held_grants held_minutes clones git rule1_secs probe_secs clone_birth presence probe_lib);   # every option the guard reads (the last three are the replay mode's); merge-settings.py checks the hook commands against the same list, and the self-test compares the two
sub opt_check {   # an option name the guard doesn't know (a typo in a hook command), or a word that is no option (the launcher keeps those under '?'), goes to errors.log: one line a day for each set of them; the hook runs on with the options it knows
  my $opt = shift; return unless ref $opt eq 'HASH';
  my @bad = map { '--' . ($_ =~ tr/_/-/r) } sort grep { $_ ne '?' && !$OPT_KNOWN{$_} } keys %$opt;
  push @bad, map { "'$_'" } @{ref $opt->{'?'} eq 'ARRAY' ? $opt->{'?'} : []};
  return unless @bad;
  my $names = clip(join(' ', @bad), 300); my @g = gmtime(now()); my $line = sprintf('%04d-%02d-%02d', $g[5] + 1900, $g[4] + 1, $g[3]) . " $names";
  my $d = "$O{state}/log"; mkp($d); my $mk = "$d/unknown-options";
  my @today = grep { index($_, substr($line, 0, 11)) == 0 } split /\n/, (slurp($mk, 65536) // '');   # the sets already reported today, one line each (hooks with different typos don't undo each other)
  return if grep { $_ eq $line } @today;
  note_error("unknown option in the hook command, ignored: $names (the options are listed in INSTALL.md under Options)");
  my @keep = @today > 19 ? @today[-19 .. -1] : @today;   # at most 20 sets a day are remembered
  if (open my $fh, '>', $mk) { print $fh map { "$_\n" } @keep, $line; close $fh }
}
sub root_show { my $r = $O{root} // ''; my $h = $ENV{HOME} // ''; $h =~ s{/+\z}{}; return (length $h && index($r, "$h/") == 0) ? '~' . substr($r, length $h) : length $r ? $r : 'root folder' }   # the root as messages name it: ~/... when it is under the home folder

# ---------- output and log ----------
sub emit {
  my $r = shift; return unless $r;
  $LOG{why} = $r->{why};
  my $ev = ($IN && ($IN->{hook_event_name} // '') eq 'PreSkillShellCommand') ? 'PreSkillShellCommand' : 'PreToolUse';
  if (defined $r->{deny}) {
    $LOG{decision} = 'deny';
    my $out = {hookSpecificOutput => {hookEventName => $ev, permissionDecision => 'deny', permissionDecisionReason => "code-guard: $r->{deny}"}};
    @$out{qw(decision reason)} = ('block', "code-guard: $r->{deny}") if $ev eq 'PreSkillShellCommand';   # the answer Claude Code's declarations give that event is a top-level block with a reason; the permissionDecision form stays beside it
    print $J->encode($out);
  } elsif (defined $r->{block}) {
    $LOG{decision} = 'block';
    print $J->encode({decision => 'block', reason => "code-guard: $r->{block}"});
  } elsif (defined $r->{context} && $ev eq 'PreToolUse') {
    $LOG{decision} = 'allow+note';
    print $J->encode({hookSpecificOutput => {hookEventName => 'PreToolUse', additionalContext => "code-guard: $r->{context}"}});
  }
}
sub finish {
  return if $REPLAY;
  my $ms = int((Time::HiRes::time() - $T0) * 1000 + 0.5);
  eval {
    my $d = "$O{state}/log"; mkp($d);
    open my $fh, '>>:utf8', "$d/guard-" . strftime('%Y%m%d', gmtime) . '.log' or return;
    my @head = (strftime('%H:%M:%S', gmtime), $MODE, ($IN && $IN->{session_id} ? substr($IN->{session_id}, 0, 8) : '-'), ($LOG{agent} // 'main'), ($LOG{tool} // '-'));
    my @aid = (($IN && ref $IN eq 'HASH' && defined $IN->{agent_id} && !ref $IN->{agent_id} && length $IN->{agent_id}) ? ('agent_id=' . safe(substr($IN->{agent_id}, 0, 64))) : ());   # a call or stop by an agent ends the row with its id; the main thread's rows are as they were
    print $fh join("\t", @head, $_->[0], '-', $_->[1], @aid), "\n" for @LOGX;   # what this hook settled on its way (decision column verdict or bg-end), each in a row of its own before the hook's row
    print $fh join("\t", @head, ($LOG{decision} // 'allow'), $ms . 'ms', ($LOG{why} // ''), @aid), "\n";
    close $fh;
  };
}

# ---------- files ----------
sub mkp { my $d = shift; return if -d $d; require File::Path; File::Path::make_path($d, {mode => 0700}); }
sub safe { my $s = shift // ''; $s =~ s/[^\w.-]/_/g; substr($s, 0, 120) }
sub sid { safe($IN->{session_id} // 'nosession') }
sub sdir { my $d = "$O{state}/sessions/" . sid(); mkp($d); $d }
sub read_json {   # a state file that is not a JSON object counts as missing, and errors.log names it (L3)
  my $p = shift; open my $fh, '<', $p or return undef; local $/; my $t = <$fh>; close $fh;
  my $v = eval { $J->decode($t) }; return $v if ref $v eq 'HASH';
  note_error("ignored $p: not a JSON object") if length($t // '');
  return undef;
}
sub note_error { my $m = shift; eval { my $d = "$O{state}/log"; mkp($d); open my $fh, '>>', "$d/errors.log" or return; print $fh iso(now()) . " $m\n"; close $fh } }
sub write_json {
  my ($p, $v) = @_; my $tmp = "$p.tmp$$";
  open my $fh, '>', $tmp or die "write $tmp: $!\n"; chmod 0600, $tmp;
  my $ok = print $fh $J->encode($v); $ok = close($fh) && $ok;   # a write that fails (no room, no quota) must not rename an empty file over a good one
  unless ($ok) { my $e = "$!"; unlink $tmp; die "write $tmp: $e\n" }
  rename $tmp, $p or die "rename $p: $!\n";
}
sub write_json_keep {   # the workflow list: a failed write leaves the old file in place and dies (write_json would replace it with an empty one, and an empty list reads as "no runs")
  my ($p, $v) = @_; my $tmp = "$p.tmp$$";
  open my $fh, '>', $tmp or die "write $tmp: $!\n"; chmod 0600, $tmp;
  my $ok = print $fh $J->encode($v); $ok = close($fh) && $ok;
  unless ($ok) { my $e = "$!"; unlink $tmp; die "write $p: $e\n" }
  rename $tmp, $p or do { my $e = "$!"; unlink $tmp; die "rename $p: $e\n" };
}
sub with_lock {
  my ($lf, $code) = @_;
  open my $fh, '>>', $lf or die "lock $lf: $!\n";
  my $t0 = Time::HiRes::time();
  until (flock($fh, LOCK_EX | LOCK_NB)) {   # wait at most about 5 s, then die: the gates that call this fail closed (the launcher blocks the call), the waste rules catch it and let the call through (L7)
    die "could not get the lock file $lf within 5 s (another code-guard hook still holds it)\n" if Time::HiRes::time() - $t0 > 5;
    Time::HiRes::sleep(0.05);
  }
  my @r = eval { $code->() }; my $e = $@; close $fh; die $e if $e;
  return wantarray ? @r : $r[0];
}
sub slurp { my ($p, $max) = @_; return undef unless defined $p; open my $fh, '<', $p or return undef; my $t = ''; read($fh, $t, $max // 1_048_576); close $fh; return $t; }

# ---------- redaction (ledger, logs, messages, saved outputs) ----------
# Order matters: auth schemes first, then whole header values, then option and name=value forms, then token shapes (S1, S2).
my $SECRET_NAME = qr/[\w-]*(?:token|secret|passw(?:or)?d|pwd|credentials?|key)s?/i;
sub redact {
  my ($s, $out) = @_; $s //= '';
  $s =~ s/\b(bearer|basic|token|digest)([ \t]+)[A-Za-z0-9._~+\/=-]{8,}/$1$2***/gi;
  my $hv = $out ? qr/[^\n]*/ : qr/[^"'\n]*/;
  $s =~ s/\b((?:proxy-)?authorization|(?:set-)?cookie|x-[\w-]*(?:token|key|auth|secret|session)[\w-]*)([ \t]*:[ \t]*)$hv/$1$2***/gi;
  $s =~ s/((?:^|[\s"'=])(?:-u|-U|--user|--proxy-user)(?:=|[ \t]*)["']?[^:\s"']*:)[^\s"']+/$1***/g;
  $s =~ s/((?:^|[\s"'])(?:-b|--cookie)(?:=|[ \t]*))("[^"]*=[^"]*"|'[^']*=[^']*'|[^\s"']*=[^\s"';]*(?:;[ \t]*[^\s"';=]+=[^\s"';]*)*;?)/$1***/g;
  $s =~ s/\b($SECRET_NAME)(["']?[ \t]*[:=][ \t]*)("(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s'"&,;}]+)/$1$2***/g;
  $s =~ s{(://[^/\s:@]+:)[^@\s/]+@}{$1***@}g;
  $s =~ s/([?&](?:[\w-]*(?:token|key|secret|password|signature)|sig|auth|code)=)[^&\s"'#]+/$1***/gi;
  $s =~ s/\b(?:gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{10,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{12,})/***/g;
  $s =~ s/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/***/g;
  $s =~ s{([A-Za-z0-9+/_-]{32,}={0,2})}{ my $x = $1; my $mixed = ($x =~ /[A-Z]/ && $x =~ /[a-z]/ && $x =~ /\d/) ? 1 : 0; ((($x =~ /[+=]/) && length($x) >= 40) || ($mixed && $x !~ m{/})) ? '***' : $x }ge unless $out;
  return $s;
}
sub redact_output { redact($_[0], 1) }   # saved outputs and error text: same rules, but long hashes and base64 bodies stay readable
sub clip { my ($t, $n) = @_; $t //= ''; $n //= 120; $t =~ s/\s+/ /g; $t =~ s/^ //; $t = redact(substr($t, 0, 4096)); return length($t) > $n ? substr($t, 0, $n) . '...' : $t }   # redact, then truncate
sub head { clip($_[0], 120) }

# ---------- PreToolUse ----------
sub pre {
  my $in = shift; my $tool = $in->{tool_name} // ''; my $ti = tin($in);
  if (my $k = tin_kind($in)) {   # a tool_input that is not an object can't be read by any rule below (tin() would give them {}): deny it, whatever the tool
    return {deny => "this call's tool_input is not a JSON object (it is $k), so code-guard can't check it and blocks the call. Call the tool again with its arguments as a JSON object.",
            why => "tool_input is not a JSON object (it is $k), so the guard can't check it"};
  }
  eval { meta_snapshot($in); 1 } or note_error('held grants: snapshot: ' . ($@ // 'unknown'));
  eval { settle_prompt($in); 1 } or note_error('prompt record: ' . ($@ // 'unknown'));
  if (held_on() && defined $in->{agent_id} && length $in->{agent_id}) { eval { agent_resolve($in); 1 } or note_error('held grants: ' . ($@ // 'unknown')) }   # before any rule: what an agent does later can't change how its launch was read
  return workflow_pre($in) if $tool eq 'Workflow';
  return taskstop_pre($in) if $tool eq 'TaskStop';
  return handback_pre($in) if $tool eq 'SubagentHandback';
  return write_gate($in) if $tool =~ /^(?:Write|Edit|MultiEdit|NotebookEdit)$/;
  if ($tool =~ /^(?:Bash|Monitor|PowerShell)$/) { my $g = bash_config_gate($in); return $g if $g }
  if ($tool =~ /^mcp__/) {   # an MCP tool can write files or run commands too: the settings and guard-file checks (the external-call rule below still applies)
    my $g = eval { mcp_config_gate($in) };
    if (!$g && $@) { note_error('MCP settings check failed: ' . substr($@, 0, 200)); return config_gate($in, 'this call', 'a settings or guard path (code-guard could not finish checking this call)', 'opaque', $tool) if canon($ti) =~ /\.claude|code-guard|settings/i }
    return $g if $g;
  }
  if ($tool eq 'Agent' || $tool eq 'Task') {
    return {deny => 'isolation "remote" runs this agent in the cloud, outside the local hooks that enforce the external-call and workflow rules. Call Agent again without isolation "remote" (local or "worktree" is fine).', why => 'agent-remote'}
      if ($ti->{isolation} // '') eq 'remote';
    eval { grant_create($in, $ti); 1 } or note_error('held grants: ' . ($@ // 'unknown'));
    return undef;
  }
  my $res; my $ok = eval { $res = decide_external($in, classify_call($tool, $ti, $in->{cwd} // '')); 1 };   # classifying the call is waste-rule work too: a failure in it is logged and the call goes through
  if (!$ok) { waste_fail('classifying the call or deciding on it', $@); return undef }
  return $res;
}

our ($R1_END, $R1_OVER);   # the clone checks of one Bash call must end by $R1_END (rule1_secs, default 8 s)
sub classify_call {
  my ($tool, $ti, $cwd) = @_;
  my $r = {items => [], possible => []};
  if ($tool eq 'Bash' || $tool eq 'Monitor' || $tool eq 'PowerShell') {
    my $cmd = $ti->{command} // '';
    local ($R1_END, $R1_OVER) = (Time::HiRes::time() + ($O{rule1_secs} // 8), 0);
    my $ps = $tool eq 'PowerShell' ? 1 : 0;   # PowerShell's text is rewritten into the form the sh reader takes, and its names are read in any case
    my $ctx = {cwd => $cwd, vars => {}, hash => {}, xenv => {}, budget => 400, r => $r, infile => 0, ps => $ps};
    analyze_script($ps ? ps_text($cmd) : $cmd, $ctx, 0);
    ps_net_scan($cmd, $ctx) if $ps;   # .NET, COM and transfer cmdlets: a possible call (review G15-1)
    $r->{refresh} = $1 if $cmd =~ /#\s*refresh:\s*(\S[^\n]{7,}?)\s*$/;
  } elsif ($tool eq 'WebFetch') {
    my $u = $ti->{url} // '';
    push @{$r->{items}}, {kind => 'web-fetch', key => 'webfetch ' . norm_url($u) . ' | ' . sha1_hex($ti->{prompt} // ''),
      summary => clip("WebFetch $u", 300), local_deny => github_local_deny($u), save => github_url($u), state => url_state($u), secret => may_print_secret($u)};
  } elsif ($tool eq 'WebSearch') {
    (my $q = lc($ti->{query} // '')) =~ s/\s+/ /g;
    push @{$r->{items}}, {kind => 'web-search', key => "websearch $q | " . canon($ti->{allowed_domains}) . canon($ti->{blocked_domains}),
      summary => clip('WebSearch "' . ($ti->{query} // '') . '"', 300)};
  } elsif ($tool =~ /^mcp__(.+?)__(.+)$/) {
    push @{$r->{items}}, {kind => 'mcp', key => "$tool " . canon($ti), summary => clip("$tool " . canon($ti), 200), nodedupe => 1} unless local_mcp($1);   # a status poll or a repeated send is not a repeat
  } elsif ($tool =~ /^(?:RemoteTrigger|PushNotification|DesignSync|McpTaskCheck)$/) {
    push @{$r->{items}}, {kind => lc($tool), key => "$tool " . canon($ti), summary => clip("$tool " . canon($ti), 200), nodedupe => 1};
  }
  return $r;
}
sub canon { my $v = shift; return defined $v ? $J->encode($v) : 'null' }
sub local_mcp { my $srv = shift; for my $n (split /\s*,\s*/, $O{local_mcp} // '') { next unless length $n; return 1 if $srv eq $n || $srv =~ /(?:^|_)\Q$n\E$/ } return 0 }
sub norm_url { my $u = shift // ''; $u =~ s/#.*$//; $u =~ s{^(\w+://)([^/]+)}{lc($1) . lc($2)}e; $u =~ s{/+$}{}; return $u }
sub url_norm {   # a GitHub URL as the rule-1 patterns read it: https:// before a bare GitHub host, the scheme and host in lower case, no user or password, no default port and no trailing dot on the host; any other text comes back as it was
  my $u = shift // '';
  my ($sch, $host, $port, $rest) = $u =~ m{\A(?:([A-Za-z][A-Za-z0-9+.-]*)://)?(?:[^/?#\s\@]*\@)?([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\.?(?::(\d*))?([/?#].*)?\z}s or return $u;
  my $h = lc $host; return $u unless $h =~ /(?:\A|\.)(?:github\.com|githubusercontent\.com)\z/;
  $h = 'raw.githubusercontent.com' if $h eq 'raw.github.com';   # the old raw host, which sends its reads on to the new one (review G14-3)
  $sch = lc($sch // 'https'); return $u unless $sch eq 'https' || $sch eq 'http';
  $port = undef if defined $port && ($port eq '' || $port eq ($sch eq 'https' ? '443' : '80'));
  return "$sch://$h" . (defined $port ? ":$port" : '') . ($rest // '');
}
sub github_url { my $u = url_norm(shift // ''); return $u =~ m{^(?:https?://)?(?:[\w.-]+\.)?(?:github\.com|raw\.githubusercontent\.com)(?::\d+)?(?:[/?#]|$)}i ? 1 : 0 }
sub sha40 { return (($_[0] // '') =~ /^[0-9a-f]{40}$/i) ? 1 : 0 }
sub api_state {   # 1: a GitHub API read of state that changes (PRs, issues, checks, runs, refs, anything at a branch); 0: a read pinned to a commit SHA
  my $ep = shift // ''; $ep =~ s{^/+}{}; my ($path, $q) = split /\?/, $ep, 2; $q //= ''; $path //= '';
  my ($ref) = $q =~ /(?:^|&)ref=([^&]+)/;
  my $rp = qr{^repos/[\w.-]+/[\w.-]+/}i;
  return 0 if $path =~ m{${rp}(?:git/(?:blobs|trees|commits|tags)|commits|tarball|zipball)/[0-9a-f]{40}/?$}i;
  return 0 if $path =~ m{${rp}compare/[0-9a-f]{40}\.{2,3}[0-9a-f]{40}$}i;
  return 0 if $path =~ m{${rp}(?:contents|readme)(?:/|$)}i && sha40($ref);
  return 1;
}
sub url_state {
  my $u = url_norm(shift // '');
  return api_state($1) if $u =~ m{^(?:https?://)?api\.github\.com/(.*)$}i;
  return sha40($1) ? 0 : 1 if $u =~ m{^(?:https?://)?raw\.githubusercontent\.com/[\w.-]+/[\w.-]+/([^/?#]+)}i;
  return sha40($1) ? 0 : 1 if $u =~ m{^(?:https?://)?(?:www\.)?github\.com/[\w.-]+/[\w.-]+/(?:blob|raw|tree|commit)/([^/?#]+)}i;
  return 1 if $u =~ m{^(?:https?://)?(?:www\.)?github\.com/[\w.-]+/[\w.-]+/(?:pulls?|issues|actions|checks|branches|commits|releases|tags|compare)(?:[/?#]|$)}i;
  return 0;
}

my $HINT_ONCE = 'This is a hint, shown once for this call in this session, so running the same call again sends it.';
sub waste_fail {   # the waste rules (rule 1, repeats, calls still running, the notes, the relaunch and clone hints, the External calls nudge) never block a call because the guard's own lock, ledger or state fails: errors.log gets a line and the call goes through
  my ($what, $err) = @_; $err = 'unknown error' unless defined $err && length $err; $err =~ s/\s+\z//;
  note_error("$what: the call is allowed (this rule is about waste, not safety): " . clip($err, 300));
  $LOG{why} = "$what failed, so the call is allowed";
}
sub marker_make {   # undef when the marker file now exists, else the reason it can't be made: a hint that can't be remembered would be shown every time, so the caller lets the call through instead
  my $f = shift; if (open my $fh, '>', $f) { close $fh; return undef }
  return "cannot write $f: $!";
}
sub decide_external {
  my ($in, $c) = @_;
  my @items = @{$c->{items}}; my @poss = @{$c->{possible}};
  return undef unless @items || @poss;
  for my $it (@items) {   # a block anywhere in the call comes before any hint, so a call that is blocked anyway shows no hint and uses none up; a block reads no state of its own
    my $ld = $it->{local_deny} or next;
    return {deny => $ld, why => "local-first $it->{kind}"} unless ref $ld;
    return {deny => $ld->{msg}, why => "local-first $it->{kind} $ld->{tag}"} if $ld->{hard};
  }
  my $res; my $ok = eval { $res = decide_external_state($in, $c, \@items, \@poss); 1 };
  if (!$ok) { waste_fail('external-call rules (the lock, ledger or state)', $@); return undef }
  return $res;
}
sub decide_external_state {
  my ($in, $c, $items, $poss) = @_; my @items = @$items; my @poss = @$poss;
  my $d = sdir();
  my @hints;   # every hint of this call that has not been shown yet: one deny shows them all, so the same call again goes through
  for my $it (@items) {   # a hint: the first such call in a session is denied, the same call (or another read of that repo) again goes through
    my $ld = $it->{local_deny} or next;
    my $mf = "$d/" . ($ld->{marker} // 'fetchhint') . '-' . safe($ld->{key});   # the missing-object hint (fetchhint), the name hint (namehint) and the clone hint (clonehint) each have a marker of their own per repo
    if (-e $mf) { $it->{local_deny} = undef; $it->{summary} .= ($ld->{given} // ' (not in the local clone; fetch hint already given)'); next }   # also a later item of this call that shares the marker an earlier item just wrote: one hint per marker
    if (my $err = marker_make($mf)) { waste_fail('hint marker', $err); $it->{local_deny} = undef; next }
    push @hints, [$it, $ld];
  }
  if (@hints) {
    my $why = join(' ; ', map { "local-first-soft $_->[0]{kind}" . (defined $_->[1]{tag} ? " $_->[1]{tag}" : '') } @hints);
    return {deny => $hints[0][1]{msg}, why => $why} if @hints == 1;
    my @m = map { $_->[1]{msg} =~ s/ This is a hint, shown once per repo per session, so running the same (?:clone|call) again sends it\.\z//r } @hints;
    return {deny => join(' Also, ', @m) . ' This is a hint, shown once per repo per session, so running the same call again sends it.', why => $why};
  }
  return with_lock("$d/.lock", sub {
    my $t = now(); my (@rep, @infl);
    my $rs = read_json("$d/state-reset.json"); my $reset = ($rs && ($rs->{ts} // '') =~ /^\d+(?:\.\d+)?$/) ? $rs->{ts} : 0;
    for my $it (@items) {
      next if $it->{nodedupe};
      my $kp = "$d/keys/" . sha1_hex($it->{key}); my $cl = read_json($kp) or next;
      if (($cl->{status} // '') eq 'background') {   # a call that moved to the background stays in flight until it ends (bg_settle); an hour after the move it gets no hint at all, like a call whose post never came
        $cl = bg_settle($d, $kp, $cl, $t) or next;
        if (($cl->{status} // '') eq 'background') { push @infl, [$it, $cl]; next }
      }
      my $ts = $cl->{ts}; $ts = 0 unless defined $ts && $ts =~ /^\d+(?:\.\d+)?$/;
      my $age = $t - $ts; my $st = $cl->{status} // '';
      if ($st eq 'pending') { push @infl, [$it, $cl] if $age < 300; next }
      next unless $st eq 'done';
      if ($it->{state} || $cl->{state}) { next if $age > $O{state_minutes} * 60 || $ts <= $reset }   # state call: short window, cleared by a push or PR change (T1)
      else { next if $age > $O{ttl_hours} * 3600 }                                                    # content call: ttl_hours
      push @rep, [$it, $cl];
    }
    my $refresh = ($O{allow_refresh} && $c->{refresh} && @rep) ? $c->{refresh} : undef;
    my @rh = $refresh ? () : @rep;   # the repeats that get a hint (a refresh comment lets a repeat through, as before)
    my (@given, @given_infl);   # calls whose hint was already shown in this session: they go through and are recorded as usual
    if (@rh || @infl) {   # an exact repeat of a call that ran, or of one still running: a hint, denied once per call per session (one marker per call key, shared by the two cases), then the same call goes through
      my $hd = "$d/repeathint"; my @fresh = grep { !-e "$hd/" . sha1_hex($_->[0]{key}) } (@rh, @infl);
      if (@fresh) {
        my $err; eval { mkp($hd); 1 } or $err = "cannot make $hd: " . ($@ =~ s/\s+\z//r);
        for my $p (@rh, @infl) { my $e = marker_make("$hd/" . sha1_hex($p->[0]{key})); $err //= $e }
        if (!defined $err) {
          my @msg; push @msg, repeat_msg(\@rh, $d) if @rh; push @msg, inflight_msg(\@infl, $d) if @infl;
          return {deny => join(' Also, ', @msg) . " $HINT_ONCE",
                  why => join(' ', (@rh ? 'repeat #' . join(',#', map { $_->[1]{n} // '?' } @rh) : ()), (@infl ? 'in-flight #' . join(',#', map { $_->[1]{n} // '?' } @infl) : ())) . ' hint'};
        }
        waste_fail('repeat hint marker', $err);   # the hint can't be remembered: the call goes through, recorded as usual
      } else { @given = @rh; @given_infl = @infl }
    }
    my $gs = '';
    $gs .= ' (repeat of #' . join(',#', map { $_->[1]{n} // '?' } @given) . '; repeat hint already given)' if @given;
    $gs .= ' (same call as #' . join(',#', map { $_->[1]{n} // '?' } @given_infl) . ', still running; hint already given)' if @given_infl;
    my $summary = clip(join(' ; ', map { $_->{summary} } @items, @poss), 1000) . $gs;
    my $n = ledger_append_locked($d, {type => 'call', ts => iso($t), epoch => $t, kind => join(',', uniq(map { $_->{kind} } @items, @poss)),
      summary => $summary, possible => (@items ? JSON::PP::false : JSON::PP::true), refresh => (defined $refresh ? clip($refresh, 200) : undef),
      agent_id => $in->{agent_id}, agent_type => $in->{agent_type}, prompt_id => $in->{prompt_id}, tool => $in->{tool_name}, tool_use_id => $in->{tool_use_id}});
    mkp("$d/keys");
    for my $it (@items) {
      next if $it->{nodedupe};
      write_json("$d/keys/" . sha1_hex($it->{key}), {ts => $t, n => $n, status => 'pending', tool_use_id => $in->{tool_use_id}, summary => clip($it->{summary}, 300),
        agent => ($in->{agent_type} // 'main'), agent_id => $in->{agent_id}, state => ($it->{state} ? 1 : 0)});
    }
    my $pd = "$O{state}/pending"; mkp($pd);
    my $save = (@items && !grep { !$_->{save} } @items) ? 1 : 0;   # outputs are kept for GitHub calls only: gh, git, github.com URLs
    my $mut = (grep { $_->{mutation} } @items) ? 1 : 0;              # a push or PR change: state calls may run again after it
    write_json("$pd/" . safe($in->{tool_use_id} // "n$n"), {sid => sid(), n => $n, keys => [map { sha1_hex($_->{key}) } grep { !$_->{nodedupe} } @items], summary => $summary, ts => $t, save => $save, reset => $mut, secret => ((grep { $_->{secret} } @items) ? 1 : 0)});
    my $why = (@items ? 'external' : 'possible') . " #$n" . (defined $refresh ? ' refresh' : '') . (@given ? ' repeat-given' : '') . (@given_infl ? ' in-flight-given' : '');
    return {why => $why} unless @items;   # a heuristic note goes into the ledger and nowhere else: the model is not asked to list it, and no report check counts it as a call
    my $isum = clip(join(' ; ', map { $_->{summary} } @items), 1000) . $gs;
    return {context => "external call recorded as #$n in the ledger $d/ledger.jsonl: $isum.", why => $why};   # no instruction to list it: the one External calls nudge at the end of the turn covers that
  });
}
sub ledger_append_locked {
  my ($d, $rec) = @_; my $lf = "$d/ledger.jsonl";
  if (($rec->{type} // '') eq 'call') {
    my $n = 1;
    if (open my $r, '<', $lf) { while (my $l = <$r>) { $n++ if $l =~ /"type":"call"/ } close $r }
    $rec->{n} = $n;
  }
  open my $w, '>>', $lf or die "ledger $lf: $!\n"; chmod 0600, $lf; print $w $J->encode($rec), "\n"; close $w;
  return $rec->{n};
}
sub repeat_msg {   # the closing hint sentence is added by the caller, once, after every message of the call
  my ($rep, $d) = @_; my @l; my $state = 0;
  for my $p (@$rep) {
    my ($it, $cl) = @$p;
    my $tf = $cl->{task} ? $cl->{task_out} : undef;   # a call that ran in the background: its output went to its task's output file, not to the result the post hook saw
    my $out = ($tf && -e $tf) ? "it ran in the background as task $cl->{task}, and its output is in $tf (" . (-s $tf) . ' bytes; open it with the Read tool)'
      : $cl->{task} ? "it ran in the background as task $cl->{task}" . ($tf ? ", and its output file $tf is gone" : '') . '; use what that task reported when it ended'
      : ($cl->{out} && -e $cl->{out}) ? "its output is saved at $cl->{out} (" . (-s $cl->{out}) . ' bytes; open it with the Read tool)'
      : ($cl->{nosave} // '') eq 'secret' ? 'code-guard does not save the output of a call that may print a secret (its words name a token, password, secret, cookie or credential), so this one was not saved; use the result that call returned'
      : $cl->{nosave} ? 'code-guard saves outputs of GitHub calls only, so this one was not saved; use the result that call returned'
      : (($O{max_out_kb} // 0) > 0 ? 'it printed no output, so there is nothing more to read' : 'its output was not saved (max_out_kb is 0)');
    my $who = ($cl->{agent} // '?') . ($cl->{agent_id} ? " (agent $cl->{agent_id})" : '');
    my $again = '';
    if ($it->{state} || $cl->{state}) { $state = 1; $again = '; as a state call it may run again from ' . iso(($cl->{ts} // 0) + $O{state_minutes} * 60) }
    push @l, '"' . clip($it->{summary}, 300) . '" already ran at ' . iso($cl->{ts}) . " (ledger #" . ($cl->{n} // '?') . " in $d/ledger.jsonl, made by $who); $out$again";
  }
  my $m = 'the same external call was already made in this session, and the rule is never to make the same call twice. ' . join('; ', @l) . '. Use that earlier result instead of calling again.';
  $m .= " State calls (PR, check, run, issue and branch reads) may repeat after $O{state_minutes} minutes, or at once after a git push or a gh pr change in this session." if $state;
  $m .= " If the data must be fresher for this task, rerun the command with a trailing '# refresh: <reason>' comment; the reason is recorded in the ledger and must appear in your report." if $O{allow_refresh};
  return $m;
}
sub inflight_msg {   # the closing hint sentence is added by the caller
  my ($inf, $d) = @_; my $nbg = grep { ($_->[1]{status} // '') eq 'background' } @$inf;
  my $m = 'the same external call is already in flight in this session (' . join('; ', map { '"' . redact($_->[0]{summary}) . '" started at ' . iso($_->[1]{ts}) . ' as ledger #' . ($_->[1]{n} // '?') . ' by ' . ($_->[1]{agent} // '?')
    . (($_->[1]{status} // '') eq 'background' ? ' and still running in the background as task ' . ($_->[1]{task} // '?') . ($_->[1]{task_out} ? ", writing its output to $_->[1]{task_out}" : '') : '') } @$inf) . ').';
  $m .= " Wait for it to finish, then read its saved output (listed in the ledger $d/ledger.jsonl)." if $nbg < @$inf;
  $m .= ' Wait for ' . ($nbg > 1 ? 'those tasks' : 'that task') . ' to finish (Claude Code ends the output file with a line "[exited with code N]"), then read the output file instead of calling again.' if $nbg;
  return $m;
}

# A call that moved to the background (a timeout of a shell command run from the REPL, Ctrl+B): its PostToolUse comes when it moves, with backgroundTaskId and
# backgroundOutputPath in tool_response and stdout empty. It runs on as a shell task: Claude Code ends the task's output file with a closing line and sends the main
# session a task notification (an agent's own tasks notify the agent, and no hook sees that). Until one of these, or a TaskStop of the task, the call counts as in
# flight, for an hour at most.
our $BG_CAP = 3600;
sub path_given {   # a path from the hook input or the environment as the guard keeps, opens and shows it (W3): on Windows its \ read as /, and then one that starts with a single / (a Git Bash path such as /d/x or /tmp/x) stays as given while any other (a drive, UNC or \\?\ path) takes its walk form (cg_path_walk); on macOS and Linux as given. undef for no path
  my $p = shift; return undef unless defined $p && !ref $p && length $p;
  return $p unless cg_os() eq 'windows';
  (my $s = $p) =~ tr{\\}{/}; return $s =~ m{\A/(?!/)} ? $s : cg_path_walk($p);
}
sub task_dirs {   # this session's tasks folders, where Claude Code writes each background task's output file (TASK.output): each one that exists, once, in the order they are tried (W3). On macOS first /private/tmp/claude-*/PROJECT/SESSION/tasks, as before; then the tasks folder beside scratchpad_dir (hook input since 2.1.257: .../SESSION/scratchpad); then SESSION/tasks in Claude Code's temporary folder: under CLAUDE_CODE_TMPDIR when it is set, and under the system's own (macOS /tmp, which is /private/tmp; Linux TMPDIR, TMP, TEMP or /tmp; Windows TEMP, TMP or TMPDIR), below claude-UID/PROJECT on macOS and Linux and below claude/PROJECT on Windows. Each path is read by path_given: on Windows \ separates, a drive path in a Windows spelling (D:\x, d:/x, \\?\D:\x) is D:/x, and a Git Bash path (/d/x) stays as given
  my $in = shift; my $sid = $in->{session_id}; return () unless defined $sid && !ref $sid && $sid =~ /\A[\w.-]+\z/;
  my $os = cg_os();
  my @d;
  if ($os eq 'darwin') { (my $projname = sess_dir($in)) =~ s{^.*/([^/]+)/[^/]+$}{$1}; push @d, bglob('/private/tmp/claude-*/' . gq($projname) . '/' . gq($sid) . '/tasks') }
  my $sp = path_given($in->{scratchpad_dir});
  push @d, "$1/tasks" if defined $sp && $sp =~ m{\A(.*/\Q$sid\E)/+scratchpad/*\z};
  my @base = ($ENV{CLAUDE_CODE_TMPDIR}, $os eq 'darwin' ? ('/private/tmp') : $os eq 'windows' ? ($ENV{TEMP}, $ENV{TMP}, $ENV{TMPDIR}) : ($ENV{TMPDIR}, $ENV{TMP}, $ENV{TEMP}, '/tmp'));
  for my $b (grep { defined && !ref && length } @base) {
    (my $x = path_given($b)) =~ s{/+\z}{};
    push @d, bglob(gq($x) . ($os eq 'windows' ? '/claude/*/' : '/claude-*/*/') . gq($sid) . '/tasks');
  }
  my %seen; return grep { -d $_ && !$seen{cg_path_key($_) // ''}++ } @d;
}
sub bg_out_path {   # the output file of a call that moved to the background: the path Claude Code gave, as path_given keeps it (on Windows a drive, UNC or \\?\ path too, in its walk form; a Git Bash path as given), when it is absolute (cg_path_root) and that task's .output file with no . or .. step; else the one in this session's tasks folder
  my ($in, $resp, $task) = @_; my $p = path_given($resp->{backgroundOutputPath});
  return $p if defined $p && length(cg_path_root($p) // '') && $p =~ m{/\Q$task\E\.output\z} && $p !~ m{/\.\.?/};
  my $sid = $in->{session_id}; return undef unless defined $sid && !ref $sid && $sid =~ /\A[\w.-]+\z/;
  if (cg_os() eq 'darwin') { my ($f) = bglob('/private/tmp/claude-*/*/' . gq($sid) . '/tasks/' . gq($task) . '.output'); return $f if $f }
  for my $d (task_dirs($in)) { my $f = "$d/$task.output"; return $f if -e $f }
  return undef;
}
sub bg_tail {   # the closing line at the end of a background task's output file: ('done' or 'failed', the file's time) for "[exited with code N]" (N 0 or not) or "[killed]"; () while there is none
  my $f = shift; return () unless defined $f && !ref $f && length $f && -f $f;
  my ($size, $m) = (stat _)[7, 9]; open(my $fh, '<', $f) or return ();
  seek($fh, $size > 200 ? $size - 200 : 0, 0); my $b = ''; read($fh, $b, 200); close $fh;
  return (($1 == 0 ? 'done' : 'failed'), $m) if $b =~ /\n\[exited with code (-?\d+)\]\n?\z/;
  return ('failed', $m) if $b =~ /\n\[killed\]\n?\z/;
  return ();
}
sub bg_end {   # under the session lock: the background call of task $task ended ($st done or failed, at $end, told by $how). Each of its keys that still holds it gets the end, the ledger a status row, and the task's index file goes. The ledger number, or undef when there was nothing to end
  my ($d, $task, $st, $end, $how, @more) = @_;
  my $xf = "$d/bg/" . safe($task) . '.json'; my $x = read_json($xf); my ($n, $tout, $hit) = ($x ? ($x->{n}, $x->{out}) : ()); my %seen;
  for my $k (grep { defined $_ && /\A[0-9a-f]{40}\z/ && !$seen{$_}++ } (($x && ref $x->{keys} eq 'ARRAY') ? @{$x->{keys}} : ()), @more) {
    my $kp = "$d/keys/$k"; my $cl = read_json($kp) or next;
    next unless ($cl->{status} // '') eq 'background' && ($cl->{task} // '') eq $task && (!$x || ($cl->{tool_use_id} // '') eq ($x->{tu} // ''));   # a later call with the same key has a record of its own
    $n //= $cl->{n}; $tout //= $cl->{task_out}; $hit = 1;
    $cl->{status} = $st; $cl->{ts} = $end; $cl->{ended} = $how; write_json($kp, $cl);
  }
  return undef unless $x || $hit;
  ledger_append_locked($d, {type => 'status', n => $n, status => $st, task => $task, task_out => $tout, ended => $how, ts => iso($end)}) if defined $n;
  write_json("$d/state-reset.json", {ts => $end, n => $n}) if $x && $x->{reset} && $st eq 'done';   # a push that ran in the background: state calls may run again once it has ended
  unlink $xf if $x;
  push @LOGX, ['bg-end', '#' . ($n // '?') . " $st: background task $task ended ($how)"];
  return $n // '?';
}
sub bg_settle {   # under the session lock, a key in the background state: the key as it is now (ended when the output file has its closing line), or undef when the call moved more than $BG_CAP seconds ago
  my ($d, $kp, $cl, $t) = @_;
  my ($st, $end) = bg_tail($cl->{task_out});
  if ($st) { bg_end($d, $cl->{task} // '', $st, $end, 'closing line', ($kp =~ m{/([0-9a-f]{40})\z})); return read_json($kp) }
  my $mv = $cl->{moved}; $mv = $cl->{ts} unless defined $mv && !ref $mv && $mv =~ /^\d+(?:\.\d+)?$/;
  return undef unless defined $mv && !ref $mv && $mv =~ /^\d+(?:\.\d+)?$/ && $t - $mv <= $BG_CAP;
  return $cl;
}
sub bg_notified {   # a task notification for a task that a recorded call moved to (its task id and tool-use id both match the index the post hook wrote): the call ended. Words for the log
  my ($p, $d) = @_; return '' unless -d "$d/bg"; my @r;
  while ($p =~ m{<task-notification>(.*?)</task-notification>}gs) {
    my $b = $1; my ($id) = $b =~ m{<task-id>([\w.-]{1,64})</task-id>} or next;
    my ($tu) = $b =~ m{<tool-use-id>([^<]{1,200})</tool-use-id>}; my ($s) = $b =~ m{<status>(completed|failed|killed|stopped)</status>};
    next unless defined $tu && defined $s;
    my $x = read_json("$d/bg/" . safe($id) . '.json') or next;
    next unless ($x->{tu} // '') eq $tu && ($x->{task} // '') eq $id;
    my ($ec) = $b =~ m{\(exit code (-?\d+)\)};
    my $st = ($s eq 'completed' && (!defined $ec || $ec == 0)) ? 'done' : 'failed';
    my $n = with_lock("$d/.lock", sub { my ($ts, $te) = bg_tail($x->{out}); return bg_end($d, $id, $ts // $st, $te // now(), "task notification, $s") });   # the closing line, when there, decides done or failed
    push @r, "#$n" if defined $n;
  }
  return @r ? '; it ends the background call ' . join(', ', @r) : '';
}
sub bg_stopped {   # a TaskStop of a task that a recorded call moved to: the call ended (failed, unless its output file already has the closing line)
  my $id = shift; return unless defined $id && !ref $id && $id =~ /\A[\w.-]{1,64}\z/;
  my $d = sdir(); my $xf = "$d/bg/" . safe($id) . '.json'; return unless -e $xf;
  with_lock("$d/.lock", sub { my $x = read_json($xf) or return; my ($ts, $te) = bg_tail($x->{out}); bg_end($d, $id, $ts // 'failed', $te // now(), 'TaskStop') });
}

# ---------- PostToolUse / PostToolUseFailure ----------
sub post_fast {
  my $i = rindex($RAW, '"tool_use_id"'); my $tuid;
  $tuid = $1 if $i >= 0 && substr($RAW, $i, 300) =~ /^"tool_use_id"\s*:\s*"([^"]+)"/;
  my $is_wf = $RAW =~ /"tool_name"\s*:\s*"Workflow"/ ? 1 : 0;
  my $pf = defined $tuid ? "$O{state}/pending/" . safe($tuid) : undef;
  my $has = ($pf && -e $pf) ? 1 : 0;
  return unless $has || $is_wf;
  $IN = $J->decode($RAW);
  %LOG = (tool => $IN->{tool_name}, agent => $IN->{agent_type});
  workflow_post($IN) if $is_wf && ($IN->{tool_name} // '') eq 'Workflow';
  ledger_post($IN, $pf) if $has;
}
sub may_print_secret {   # 1 when a call's words name a token, password, secret, cookie or credential as a whole word, the repo slots of GitHub URLs and API paths left out (a repo named secrets-manager or tokenizer is not one)
  for my $x (@_) {
    my $y = $x // '';
    $y =~ s{(?:\bapi\.github\.com/repos/|github\.com[/:]|githubusercontent\.com/|(?:^|/)repos/)[\w.-]+/[\w.-]+}{/}gi;
    return 1 if $y =~ /(?<![A-Za-z0-9])(?:tokens?|passwords?|passwd|secrets?|cookies?|credentials?)(?![A-Za-z0-9])/i;
  }
  return 0;
}
sub ledger_post {
  my ($in, $pf) = @_;
  my $p = read_json($pf) or return; unlink $pf;
  my $d = "$O{state}/sessions/" . safe($p->{sid}); mkp($d);
  my $resp = $in->{tool_response};
  my ($text, $failed) = ('', $MODE eq 'postfail' ? 1 : 0);   # failed only on PostToolUseFailure or an interrupt; output only on stderr counts as done (T2)
  if (ref $resp eq 'HASH' && (exists $resp->{stdout} || exists $resp->{stderr})) {
    $text = ($resp->{stdout} // '') . (length($resp->{stderr} // '') ? "\n[stderr]\n$resp->{stderr}" : '');
    $failed = 1 if $resp->{interrupted} && !$resp->{backgroundTaskId};
  } elsif (defined $resp) { $text = ref $resp ? $J->encode($resp) : $resp }
  $text = $in->{error} if $failed && !length($text) && defined $in->{error};
  my $bg = (!$failed && ref $resp eq 'HASH' && defined $resp->{backgroundTaskId} && !ref $resp->{backgroundTaskId} && $resp->{backgroundTaskId} =~ /\A[\w.-]{1,64}\z/) ? $resp->{backgroundTaskId} : undef;   # it moved to the background and runs on as that shell task
  my $bgout = $bg ? bg_out_path($in, $resp, $bg) : undef;
  my ($out, $nosave);
  if (length $text && ($O{max_out_kb} // 0) > 0) {
    my $secretish = exists $p->{secret} ? $p->{secret} : (($p->{summary} // '') =~ /\b(?:auth\s+token|token|password|secret|cookie|credential)/i);   # a pending file written before the secret flag: the old test of its summary
    if (!$p->{save}) { $nosave = 1 }
    elsif ($secretish) { $nosave = 'secret' }   # the call may print a secret: nothing is written, and a repeat hint says why
    else {
      mkp("$d/out"); $out = "$d/out/$p->{n}.txt"; my $cap = $O{max_out_kb} * 1024;
      open my $fh, '>:utf8', $out or die "out $out: $!\n"; chmod 0600, $out;
      print $fh substr(redact_output(substr($text, 0, $cap + 4096)), 0, $cap);   # redact, then truncate
      close $fh;
    }
  }
  with_lock("$d/.lock", sub {
    for my $k (@{$p->{keys} || []}) {
      my $cp = "$d/keys/$k"; my $cl = read_json($cp) or next;
      next unless ($cl->{tool_use_id} // '') eq ($in->{tool_use_id} // '');
      if ($bg) { $cl->{status} = 'background'; $cl->{task} = $bg; $cl->{task_out} = $bgout; $cl->{moved} = now() }   # ts stays its start: it is still in flight
      else { $cl->{status} = $failed ? 'failed' : 'done'; $cl->{ts} = now() }
      $cl->{out} = $out if $out; $cl->{nosave} = $nosave if $nosave;
      write_json($cp, $cl);
    }
    if ($bg) { mkp("$d/bg"); write_json("$d/bg/" . safe($bg) . '.json', {n => $p->{n}, tu => $in->{tool_use_id}, task => $bg, out => $bgout, keys => $p->{keys}, reset => ($p->{reset} ? 1 : 0), moved => now()}) }   # found again by its task id (the notification, a TaskStop)
    ledger_append_locked($d, {type => 'status', n => $p->{n}, status => ($bg ? 'background' : $failed ? 'failed' : 'done'), out => $out, ($bg ? (task => $bg, task_out => $bgout) : ()), ts => iso(now())});
    write_json("$d/state-reset.json", {ts => now(), n => $p->{n}}) if $p->{reset} && !$failed;
  });
  $LOG{decision} = 'recorded'; $LOG{why} = "#$p->{n} " . ($bg ? "background $bg" : $failed ? 'failed' : 'done');
}

# ---------- reports (Stop, SubagentStop, SubagentHandback) ----------
our $LEDGER_END = 0;
sub ledger_entries {   # $from: byte offset to start at (the main Stop reads only what came after its last check); $want: text a call line must contain
  my ($d, $filter, $from, $want) = @_; my (@calls, %st);
  $LEDGER_END = 0;
  open my $fh, '<', "$d/ledger.jsonl" or return ();
  my $size = -s $fh; $from = 0 if !$from || $from > $size; seek($fh, $from, 0) if $from;
  my $end = $from;
  while (my $l = <$fh>) {
    last unless $l =~ /\n\z/;   # a line still being written
    $end += length $l;
    if (index($l, '"type":"status"') >= 0) {
      my ($n) = $l =~ /"n":(\d+)/; my ($s) = $l =~ /"status":"(\w+)"/; my ($o) = $l =~ /"out":"((?:[^"\\]|\\.)*)"/;
      $st{$n} = {status => $s, out => $o} if defined $n; next;
    }
    next if defined $want && index($l, $want) < 0;
    my $e = eval { $J->decode($l) }; next unless ref $e eq 'HASH';   # skip lines that are not JSON objects (L3)
    push @calls, $e;
  }
  close $fh; $LEDGER_END = $end;
  for my $e (@calls) { if (my $s = $st{$e->{n} // 0}) { $e->{status} = $s->{status}; $e->{out} = $s->{out} } }
  return grep { $filter->($_) } @calls;
}
sub report_has_line {   # the label "External calls" (also "External API calls", "External-calls", "External call"; any letter case; after a list number, quote or heading mark), followed by a colon after at most a short note without sentence punctuation, or alone on its line (a heading, with at most a note in brackets), or one of the "none" forms; a sentence that only starts with those words is not the line (F25)
  my $t = shift // '';
  return 1 if report_says_none($t);
  return $t =~ /^[ \t>*_#-]*(?:\d+[.)][ \t]*)?[*_]*(?:no[ \t]+)?external(?:[ -]\w+)?[ -]calls?\b(?:[^\n:.!?]{0,24}:|[*_]*(?:[ \t]*\([^()\n]{0,20}\))?[*_]*[ \t\r]*$)/im ? 1 : 0;
}
sub report_says_none {
  my $t = shift // '';
  my $but = qr/(?![^\n]{0,24}?\b(?:beyond|except|other than|apart from|besides|outside|but)\b)/i;
  return 1 if $t =~ /^[ \t>*_#-]*(?:\d+[.)][ \t]*)?[*_]*no[ \t]+external(?:[ -]\w+)?[ -]calls?\b$but/im;
  return 1 if $t =~ /^[ \t>*_#-]*(?:\d+[.)][ \t]*)?[*_]*external(?:[ -]\w+)?[ -]calls?\b[^\n]{0,24}?(?:[:\-\x{2013}\x{2014}.]|\bwere\b|\bmade\b)[ \t]*\**[ \t]*(?:none|0|nil|n\/a|no\b)$but/im;
  return 0;
}
sub report_problem {
  my ($text, $ents) = @_;
  my @defs = grep { !$_->{possible} && ($_->{status} // '') ne 'failed' } @$ents;
  return "your report has no 'External calls:' line." unless report_has_line($text);
  return 'your report says there were no external calls, but the ledger records ' . scalar(@defs) . '.' if report_says_none($text) && @defs;
  return undef;
}
sub ledger_list {
  my $ents = shift;
  return '  (none recorded)' unless @$ents;
  if (@$ents > 30) { my @h = @$ents[0 .. 29]; return ledger_list(\@h) . "\n  ... and " . (@$ents - 30) . ' more in the ledger' }
  return join("\n", map { "  #$_->{n} [$_->{kind}] $_->{summary}" . ($_->{possible} ? ' (possible, heuristic)' : '') . ($_->{status} ? " ($_->{status})" : '')
    . ($_->{refresh} ? " refresh: $_->{refresh}" : '') . ' by ' . ($_->{agent_type} // 'main') } @$ents);
}
sub stop_hook {
  my $in = shift; my $sub = $MODE eq 'substop';
  eval { wf_reconcile($in) if ref $in->{background_tasks} eq 'ARRAY'; 1 } or note_error('workflow list at Stop: ' . ($@ // 'unknown'));   # a failure here must not skip what follows
  eval { wf_drop_reserved($in) if $MODE eq 'stop'; 1 } or note_error('workflow reservation at Stop: ' . ($@ // 'unknown'));
  if ($sub) { grants_end($in) } else { eval { ask_record($in); 1 } or note_error('approval line: ' . ($@ // 'unknown')) }   # both come before every early return below; a failure in either must not skip the report check
  if ($sub && ($in->{agent_type} // '') eq 'workflow-subagent') { $LOG{why} = 'workflow agent: its calls are covered by the main thread report'; return undef }
  if ($sub) { $LOG{why} = 'subagent report: not checked (subagent reports are exempt)'; return undef }   # never blocks: the main thread's report lists every call, including the subagents'
  my $r; my $ok = eval { $r = report_check($in); 1 };
  if (!$ok) { waste_fail('External calls check', $@); return undef }   # the nudge fails open: the guard's own state never holds a reply back
  return $r;
}
sub report_check {   # the External calls nudge: only when real calls were made since the last checked reply and the reply doesn't list them (no line, or "none"); once per session
  my $in = shift;
  my $text = $in->{last_assistant_message} // '';
  my $d = sdir();
  my $ck = read_json("$d/stop-checked.json") || {n => 0};
  my $ckn = ($ck && ($ck->{n} // '') =~ /^\d+$/) ? $ck->{n} : 0; my $ckoff = ($ck && ($ck->{off} // '') =~ /^\d+$/) ? $ck->{off} : 0;
  my @ents = ledger_entries($d, sub { ($_[0]{n} // 0) > $ckn }, $ckoff);
  my $end = $LEDGER_END;
  my $mark = sub { return if !@ents; my $mx = $ckn; for (@ents) { $mx = $_->{n} if ($_->{n} // 0) > $mx } write_json("$d/stop-checked.json", {n => $mx, off => $end, ts => now()}) };
  my @real = grep { !$_->{possible} } @ents;   # a heuristic note is not a call: it neither triggers the check nor appears in the list
  if (!@real && ($O{main_stop} // '') ne 'always') { $mark->(); return undef }
  if ($text !~ /\S/) {   # no text to check: let it stop, but an empty main-thread text covers nothing (E4)
    $LOG{why} = 'no text to check; the ledger entries stay open for the next report';
    return undef;
  }
  my $prob = report_problem($text, \@real);
  if (!$prob) { $mark->(); return undef }
  if ($in->{stop_hook_active}) { $mark->(); $LOG{decision} = 'violation-logged'; $LOG{why} = "already blocked once: $prob"; return undef }
  my $nf = "$d/report-nudge";   # one nudge per session: the first reply with a problem is blocked, later replies go through
  if (-e $nf) { $mark->(); $LOG{decision} = 'violation-logged'; $LOG{why} = "this session's one nudge was already used: $prob"; return undef }
  if (my $err = marker_make($nf)) { waste_fail('External calls nudge marker', $err); $LOG{why} .= ": $prob"; return undef }
  my $how = reply_asks($text) ? "Write the External calls line first ('External calls: none', or 'External calls:' followed by one line per call, grouping repeated kinds), then end your reply with the approval line again as its last line: a go-ahead counts only after a reply whose very last line is that exact line." : "End your report with a line 'External calls: none', or 'External calls:' followed by one line per call (group repeated kinds if there are many).";
  return {block => "$prob $how The ledger for the calls since your last checked report, including subagents and workflow agents, ($d/ledger.jsonl) records:\n" . ledger_list(\@real)
    . "\n(This reminder is shown once per session; later reports go through.)", why => $prob};
}
sub handback_pre {   # a subagent's hand-back message is a subagent report: exempt, like SubagentStop (it used to be denied up to twice for a missing line)
  $LOG{why} = 'subagent hand-back: not checked (subagent reports are exempt)';
  return undef;
}


# ---------- the held approval (change 4B) ----------
# The hook input alone can't tie an Agent launch to the agent that runs: calls by an agent carry agent_id, and the prompt_id on them follows the user's current prompt (the
# ledger of 2026-12-09 holds agents whose calls carry two and three prompt_ids), with no parent id. The tie used here is Claude Code's own sidecar file for each agent,
# <project>/<session>/subagents/agent-AGENTID.meta.json: toolUseId is the tool_use_id of the Agent call that launched it, spawnDepth is 1 for an agent the main thread
# launched. The launch is recorded when the main thread's Agent call passes while an approval is on (a grant); an agent's first hooked call looks its own sidecar up ONCE, and
# the answer (a grant or none) is kept in the session folder, so rewriting the sidecar later changes nothing. Anything unclear (no sidecar, no id, another depth, another
# type, a launch already claimed, no grant) gives no grant. A grant ends at the first of: SubagentStop, a user message with stop intent, held-minutes (90) after the
# approving message. It is never given to workflow agents or to agents launched by agents, and --held-grants 0 turns the whole thing off.
sub held_on { return (defined $O{held_grants} ? $O{held_grants} : 1) ? 1 : 0 }
sub agent_meta_path {   # Claude Code's sidecar file for an agent; the transcript_path of a hook call is the main session's, but a path inside the subagents folder is read as that folder too
  my ($in, $aid) = @_; my $sdr = sess_dir($in); my $tp = $in->{transcript_path} // ''; (my $proj = cg_path_walk($tp) // $tp) =~ s{/[^/]*$}{}; my $sid = $in->{session_id} // '';
  return $proj =~ m{/\Q$sid\E/subagents$} ? "$proj/agent-$aid.meta.json" : "$sdr/subagents/agent-$aid.meta.json";
}
sub meta_seen {   # the sidecar of an agent as it was first seen (the first hooked call after it appeared, by anyone), so rewriting it later changes nothing
  my ($in, $aid) = @_; my $d = sdir(); my $sf = "$d/seen/$aid.json";
  my $s = read_json($sf); return $s if $s;
  my $m = read_json(agent_meta_path($in, $aid)) or return undef;
  my %k = map { $_ => $m->{$_} } qw(toolUseId spawnDepth agentType); mkp("$d/seen"); write_json($sf, \%k); return \%k;
}
sub meta_snapshot {   # before any rule, on every hooked call while a grant file exists: each sidecar in this session's subagents folder is recorded before the call that is about to run can change it
  my $in = shift; return unless held_on(); my $d = sdir(); return unless -d "$d/grants";
  my $sd = agent_meta_path($in, 'x'); $sd =~ s{/[^/]*$}{};
  for my $mf (bglob(gq($sd) . '/agent-*.meta.json')) {
    next unless $mf =~ m{/agent-([A-Za-z0-9_-]{1,64})\.meta\.json$}; my $aid = $1;
    next if -e "$d/seen/$aid.json"; my $m = read_json($mf) or next;
    next unless defined $m->{toolUseId} && defined $m->{spawnDepth} && defined $m->{agentType};   # a sidecar the harness has not finished writing is read again at the agent's own first call
    my %k = map { $_ => $m->{$_} } qw(toolUseId spawnDepth agentType); mkp("$d/seen"); write_json("$d/seen/$aid.json", \%k);
  }
}
sub agent_id_ok { my $ag = shift; return (defined $ag && !ref $ag && $ag =~ /^[A-Za-z0-9_-]{1,64}$/) ? 1 : 0 }
sub grant_file { my ($d, $launch) = @_; return "$d/grants/" . safe($launch) . '.json' }
sub hg_log { my ($d, $rec) = @_; my $f = "$d/held-grants.jsonl"; if (open my $fh, '>>', $f) { chmod 0600, $f; print $fh $J->encode({ts => iso(now()), %$rec}), "\n"; close $fh } }
sub grant_valid {   # why not, or undef when the grant still holds
  my ($d, $g) = @_;
  return 'it ended' if $g->{ended};
  return 'it expired' if !defined $g->{until} || ref $g->{until} || $g->{until} !~ /^\d+$/ || $g->{until} <= now();
  my $rv = read_json("$d/grants-revoked.json");
  return 'a user message with stop intent revoked it' if $rv && defined $rv->{epoch} && $rv->{epoch} =~ /^\d+$/ && $rv->{epoch} >= ($g->{created} // 0);
  return undef;
}
# A prompt the model schedules for itself (ScheduleWakeup, CronCreate, /loop) reaches UserPromptSubmit as plain text: the hook input holds nothing that says it was scheduled, and nothing in it marks
# a claude -p run either. Claude Code writes a prompt's transcript row just before the hook runs, and only a message the user typed (or sent while a turn ran, an attachment row) has a human origin
# there. So a prompt.json record counts as the user's only when the transcript shows a human prompt at its time (within 5 s). Anything else voids it: non-human prompts alone, and nothing to judge by
# (no transcript, a file that can't be read, no readable prompt row in the window). A human row JSON::PP can't decode still counts when its own top level says so (raw_prompt_row).
sub prompt_origin {   # 'human', 'other' (only non-human prompts at the record's time) or 'unknown' (nothing to judge by: no transcript, no prompt row within 5 s); only 'human' keeps the record
  my ($in, $rec) = @_;
  my $ep = $rec->{epoch}; return 'unknown' unless defined $ep && !ref $ep && $ep =~ /^\d+$/;
  my $tp = $in->{transcript_path}; return 'unknown' unless defined $tp && !ref $tp && length $tp; $tp = cg_path_walk($tp);   # on windows its folders end at \ too (W1)
  my $sid = $in->{session_id}; $tp =~ s{/\Q$sid\E/subagents/(?:workflows/[\w.-]+/)?[^/]*$}{/$sid.jsonl} if defined $sid && !ref $sid && $sid =~ /^[\w.-]+\z/;   # an agent's call: the main transcript
  return 'unknown' unless -f $tp;
  my $size = -s $tp; my $want = $size < 4_194_304 ? $size : 4_194_304;
  open my $fh, '<', $tp or return 'unknown'; seek($fh, $size - $want, 0); my $buf = ''; read($fh, $buf, $want); close $fh;
  $buf =~ s/\A[^\n]*\n?// if $size > $want;   # the read began inside a row: that part of a row is not judged
  require Time::Local; my ($seen, $human) = (0, 0);
  for my $l (reverse split /\n/, $buf) {
    next unless $l =~ /"type"\s*:\s*"user"/ || $l =~ /"queued_command"/;
    next if $l =~ /"type"\s*:\s*"tool_result"/;
    next unless $l =~ /"timestamp"\s*:\s*"(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)/;
    my $t = Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1);
    last if $t < $ep - 60;
    next if $t < $ep - 5 || $t > $ep + 5;
    my $e = eval { $J->decode($l) };
    if (ref $e ne 'HASH') { my $k = raw_prompt_row($l, $ep); if (defined $k) { $seen++; $human++ if $k eq 'human' } next }   # a row JSON::PP can't decode (a lone surrogate escape, say): judged by its own top level, read without decoding
    my $a = ref $e->{attachment} eq 'HASH' ? $e->{attachment} : undef;
    next if $a ? ($a->{type} // '') ne 'queued_command' : ($e->{type} // '') ne 'user';
    my $o = $a ? $a->{origin} : $e->{origin};
    $seen++;
    $human++ if (ref $o eq 'HASH' && ($o->{kind} // '') eq 'human') || ($e->{turnOrigin} // '') eq 'human' || ($e->{promptSource} // '') =~ /^(?:typed|queued|suggestion_accepted)$/;
  }
  return $human ? 'human' : $seen ? 'other' : 'unknown';
}
sub raw_members {   # the members of one JSON object, each value kept as its raw text and no string in it decoded (for a row JSON::PP can't decode); undef unless the text is one well-formed object with no key twice
  my $s = shift; return undef unless defined $s && !ref $s;
  my (%m, @open, $key, $vs); my $want = 'open'; my $n = length $s; pos($s) = 0;   # $want: what the object's own level takes next (open, key, colon, value, next, end)
  while (1) {
    $s =~ /\G[ \t\r\n]+/gc; my $p = pos($s) // 0; last if $p >= $n;
    my $c = substr($s, $p, 1);
    if ($c eq '"') {   # a string, skipped to its closing quote: what is in it is never read
      my $q = $p + 1;
      while (1) { pos($s) = $q; $s =~ /\G[^"\\]+/gc; $q = pos($s) // $q; return undef if $q >= $n; if (substr($s, $q, 1) eq '\\') { $q += 2; next } $q++; last }
      pos($s) = $q; return undef unless @open;
      if (@open == 1) {
        if ($want eq 'key') { $key = substr($s, $p, $q - $p); return undef if exists $m{$key}; $want = 'colon' }
        elsif ($want eq 'value') { $m{$key} = substr($s, $p, $q - $p); $want = 'next' }
        else { return undef }
      }
      next;
    }
    pos($s) = $p + 1;
    if ($c eq '{' || $c eq '[') {
      if (!@open) { return undef unless $want eq 'open' && $c eq '{'; $want = 'key' }
      elsif (@open == 1) { return undef unless $want eq 'value'; ($vs, $want) = ($p, 'next') }
      push @open, ($c eq '{' ? '}' : ']'); next;
    }
    if ($c eq '}' || $c eq ']') {
      return undef unless @open && $open[-1] eq $c; pop @open;
      if (!@open) { return undef unless $want eq 'next' || ($want eq 'key' && !%m); $want = 'end' }
      elsif (@open == 1) { $m{$key} = substr($s, $vs, $p + 1 - $vs) }
      next;
    }
    return undef unless @open;
    if ($c eq ':') { if (@open == 1) { return undef unless $want eq 'colon'; $want = 'value' } next }
    if ($c eq ',') { if (@open == 1) { return undef unless $want eq 'next'; $want = 'key' } next }
    pos($s) = $p; return undef unless $s =~ /\G(?:true|false|null|-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)/gc;
    if (@open == 1) { return undef unless $want eq 'value'; $m{$key} = substr($s, $p, pos($s) - $p); $want = 'next' }
  }
  return $want eq 'end' ? \%m : undef;
}
sub raw_prompt_row {   # a prompt row JSON::PP can't decode, judged by its own top level as Claude Code wrote it: 'human', 'other', or undef (not a prompt row, not one whole object, or stamped outside the 5 s)
  my ($l, $ep) = @_;
  my $m = raw_members($l) or return undef;
  my $plain = sub { my $v = shift; return (defined $v && $v =~ /\A"([^"\\]*)"\z/) ? $1 : '' };   # a string with no escape in it; anything else reads as nothing
  return undef unless $plain->($m->{'"timestamp"'}) =~ /^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)/;
  my $t = eval { require Time::Local; Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1) }; return undef unless defined $t && $t >= $ep - 5 && $t <= $ep + 5;
  my $a = (($m->{'"attachment"'} // '') =~ /\A\{/) ? raw_members($m->{'"attachment"'}) : undef;
  if ($a) { return undef unless $plain->($a->{'"type"'}) eq 'queued_command' } else { return undef unless $plain->($m->{'"type"'}) eq 'user' }
  my $o = $a ? $a->{'"origin"'} : $m->{'"origin"'}; my $om = (($o // '') =~ /\A\{/) ? raw_members($o) : undef;
  return (($om && $plain->($om->{'"kind"'}) eq 'human') || $plain->($m->{'"turnOrigin"'}) eq 'human' || $plain->($m->{'"promptSource"'}) =~ /^(?:typed|queued|suggestion_accepted)\z/) ? 'human' : 'other';
}
sub verdict_for { my ($d, $rec) = @_; my $vf = read_json("$d/prompt-verdict.json"); return ($vf && ($vf->{epoch} // '') eq ($rec->{epoch} // '') && ($vf->{ts} // '') eq ($rec->{ts} // '')) ? $vf->{verdict} : undef }
sub settle_prompt {   # at a PreToolUse: fix the verdict for this prompt record once it cannot change (a human prompt seen, or the record is 5 s old so its row has been written); before that each call looks again. prompt.json itself is not touched
  my $in = shift; my $d = sdir(); my $rec = read_json("$d/prompt.json") or return; return if defined verdict_for($d, $rec);
  my $o = prompt_origin($in, $rec); return if $o ne 'human' && now() - ($rec->{epoch} // 0) < 5;
  my $now = read_json("$d/prompt.json"); return unless $now && ($now->{epoch} // '') eq ($rec->{epoch} // '') && ($now->{ts} // '') eq ($rec->{ts} // '');   # a newer prompt came meanwhile: its own call settles it
  write_json("$d/prompt-verdict.json", {epoch => $rec->{epoch}, ts => $rec->{ts}, verdict => $o});
  push @LOGX, ['verdict', 'the prompt of ' . ($rec->{ts} // '?') . " is $o (" . ($o eq 'other' ? 'the transcript shows no message the user typed at its time' : 'nothing to judge it by') . '), so its '
    . join(' ', ($rec->{stop} ? 'stop-intent=1' : ()), ($rec->{cfg} ? 'cfg=1 via=' . ($rec->{cfg_via} // 'keyword') : ()), ($rec->{stop_approved} ? 'stop-approved=1' : ())) . ' approve nothing']
    if $o ne 'human' && ($rec->{cfg} || $rec->{stop} || $rec->{stop_approved});   # the prompt's own log row showed its flags before this could be judged; this row says they are void
}
sub user_prompt_record { my $in = shift; my $d = sdir(); my $rec = read_json("$d/prompt.json") or return undef; my $o = verdict_for($d, $rec) // prompt_origin($in, $rec); return $o eq 'human' ? $rec : undef }   # fail closed: a record the transcript doesn't show as the user's approves nothing
sub prompt_record_current {   # 0 when the transcript has a human message more than 2 s newer than the prompt record: the prompt hook failed or did not run for it (the same test latest_user_intent makes)
  my ($in, $rec) = @_;
  my $tr = transcript_last_human(ref $in eq 'HASH' ? ($in->{transcript_path}, $in->{session_id}) : ());
  return ($tr && $tr->{epoch} > ($rec->{epoch} // 0) + 2) ? 0 : 1;
}
sub approval_via {   # '' when the user's latest message approved nothing, else how: keyword or go-ahead
  my $in = shift;
  my $rec = user_prompt_record($in) or return '';
  return '' unless $rec->{cfg} && prompt_record_current($in, $rec);   # the transcript is read only while the record says approved
  return (defined $rec->{cfg_via} && !ref $rec->{cfg_via} && length $rec->{cfg_via}) ? $rec->{cfg_via} : 'keyword';
}
sub approval_void {   # 'other' or 'unknown' (prompt_origin's words) when the prompt record holds one of the named flags but the transcript does not show it as a message the user typed, so its words approve nothing; else undef. Only for the text of a refusal (F26)
  my ($in, @flags) = @_; my $d = sdir(); my $rec = read_json("$d/prompt.json");
  return undef unless ref $rec eq 'HASH' && grep { $rec->{$_} } @flags;
  my $o = verdict_for($d, $rec) // prompt_origin($in, $rec);
  return $o eq 'human' ? undef : $o;
}
sub void_why {   # why the transcript does not vouch for the message, for a refusal (F26)
  return $_[0] eq 'other' ? 'the transcript does not show that the user typed it (the prompts at its time are ones the user did not type: a scheduled wake, cron task or loop, or a headless run)'
                          : "the transcript could not confirm that the user typed it (there is no transcript, it can't be read, or it has no prompt row from that time in its last 4 MiB, as when a long message or large reads come before the first call)";
}
sub grant_create {   # the main thread's Agent call passes while the approval flag is on
  my ($in, $ti) = @_;
  return unless held_on();
  return if defined $in->{agent_id} && length $in->{agent_id};   # an agent launched this one: no grant
  my $d = sdir(); my $rec = user_prompt_record($in); return unless $rec && $rec->{cfg} && prompt_record_current($in, $rec);
  my $ap = $rec->{epoch}; return unless defined $ap && !ref $ap && $ap =~ /^\d+$/;
  my $tid = $in->{tool_use_id}; return unless defined $tid && !ref $tid && $tid =~ /^[\w.-]{1,120}$/;
  my $until = $ap + ($O{held_minutes} // 90) * 60; return if $until <= now();
  my $st = $ti->{subagent_type}; $st = undef unless defined $st && !ref $st && length $st;   # named only when the Agent call named it
  mkp("$d/grants");
  write_json(grant_file($d, $tid), {launch => $tid, created => now(), approved => $ap + 0, until => $until, via => (approval_via($in) || 'keyword'), (defined $st ? (subagent_type => $st) : ())});
  hg_log($d, {ev => 'grant', launch => $tid, until => iso($until), via => (approval_via($in) || 'keyword'), (defined $st ? (subagent_type => $st) : ())});
}
sub agent_resolve {   # once per agent id, at its first hooked call: {grant => LAUNCH or undef}
  my $in = shift; my $aid = $in->{agent_id}; return undef unless agent_id_ok($aid);
  my $d = sdir(); my $af = "$d/agents/$aid.json";
  my $ag = read_json($af); return $ag if $ag;
  return with_lock("$d/.lock", sub {
    my $ag2 = read_json($af); return $ag2 if $ag2;
    my ($grant, $why) = (undef, 'no open grant');
    my $gd = "$d/grants"; my $open = 0;
    if (-d $gd) { for my $gf (bglob(gq($gd) . '/*.json')) { my $g = read_json($gf) or next; $open++ if !defined $g->{agent_id} && !grant_valid($d, $g) } }
    if ($open) {
      my $meta = meta_seen($in, $aid); my $tid = $meta ? $meta->{toolUseId} : undef;
      if (!$meta) { $why = 'the agent sidecar file (subagents/agent-ID.meta.json) is missing or is not a JSON object' }
      elsif (!defined $tid || ref $tid || $tid !~ /^[\w.-]{1,120}$/) { $why = 'the sidecar has no launching tool_use_id' }
      elsif (!defined $meta->{spawnDepth} || ref $meta->{spawnDepth} || $meta->{spawnDepth} !~ /^1$/) { $why = 'the agent was not launched directly by the main thread (spawnDepth is not 1)' }
      elsif (($meta->{agentType} // '') eq 'workflow-subagent' || ($in->{agent_type} // '') eq 'workflow-subagent') { $why = 'a workflow agent never holds a grant' }
      else {
        my $g = read_json(grant_file($d, $tid));
        if (!$g) { $why = "no grant for launch $tid" }
        elsif (defined $g->{agent_id}) { $why = "launch $tid was already claimed by another agent" }
        elsif (my $bad = grant_valid($d, $g)) { $why = "the grant for launch $tid: $bad" }
        elsif (($meta->{agentType} // '') ne ($in->{agent_type} // '') || (defined $g->{subagent_type} && $g->{subagent_type} ne ($in->{agent_type} // ''))) { $why = 'the agent type differs from the one launched' }
        else { $grant = $g->{launch}; undef $why; $g->{agent_id} = $aid; $g->{claimed} = now(); write_json(grant_file($d, $grant), $g) }
      }
    }
    mkp("$d/agents"); write_json($af, {grant => $grant, (defined $why ? (why => $why) : ()), ts => now()});
    hg_log($d, defined $grant ? {ev => 'claim', agent_id => $aid, launch => $grant} : {ev => 'no-grant', agent_id => $aid, why => $why}) if $open || defined $grant;
    return {grant => $grant};
  });
}
sub held_ok {   # a call by an agent: the grant it holds, or undef
  my $in = shift; return undef unless held_on() && agent_id_ok($in->{agent_id});
  return undef if -e sdir() . "/agents/$in->{agent_id}.ended";   # the agent stopped (SubagentStop wrote this, with no lock and no write into grants/)
  my $ag = eval { agent_resolve($in) }; return undef unless $ag && defined $ag->{grant};
  my $d = sdir(); my $g = read_json(grant_file($d, $ag->{grant})) or return undef;
  return undef if ($g->{agent_id} // '') ne $in->{agent_id} || grant_valid($d, $g);
  return $g;
}
sub grants_end {   # SubagentStop: the agent's grant ends; an agent resumed later doesn't get it back
  my $in = shift; return unless held_on() && agent_id_ok($in->{agent_id});
  my $aid = $in->{agent_id}; my $d = sdir(); my ($ag, $marked, $gone) = (undef, 0, 0);
  if (-d "$d/grants") {   # the end that needs neither the session lock nor a write into grants/: a file by agent id, which held_ok looks for first
    my $mk = "$d/agents/$aid.ended";
    $marked = eval { mkp("$d/agents"); open(my $fh, '>', $mk) or die "write $mk: $!\n"; close($fh) or die "write $mk: $!\n"; 1 } ? 1 : 0;
    note_error("held grants: SubagentStop of $aid: " . ($@ // 'unknown')) unless $marked;
  }
  eval {
    $ag = agent_resolve($in);   # an agent that stops before any hooked call is resolved now, so its launch can't be claimed afterwards
    with_lock("$d/.lock", sub {
      return unless $ag && defined $ag->{grant};
      my $gf = grant_file($d, $ag->{grant}); my $g = read_json($gf);
      if ($g && !$g->{ended}) { $g->{ended} = now(); write_json($gf, $g); hg_log($d, {ev => 'end', agent_id => $aid, launch => $g->{launch}, why => 'the agent stopped'}) }
      $gone = 1;
    });
    1;
  } or note_error("held grants: SubagentStop of $aid: " . ($@ // 'unknown'));
  unlink grant_file($d, $ag->{grant}) if !$marked && !$gone && $ag && defined $ag->{grant};   # neither record could be written: take the grant itself away (an unlink needs no room and no lock)
}
sub grants_revoke {   # a user message with stop intent ends every held grant
  my $d = sdir(); my $gd = "$d/grants"; return unless -d $gd;
  my $err; eval { write_json("$d/grants-revoked.json", {epoch => now(), ts => iso(now())}); 1 } or $err = $@ || "unknown\n";
  if (defined $err) {   # the record every grant is checked against can't be written (a read-only session folder, no room): end each grant where it lies, or take the file away (an unlink needs no room)
    for my $gf (bglob(gq($gd) . '/*.json')) {   # under the session lock, like the claim that also rewrites a grant; no lock or no room: unlink
      my $done = eval { with_lock("$d/.lock", sub { my $g = read_json($gf) or return 1; $g->{ended} = now(); write_json($gf, $g); 1 }) };
      unlink $gf unless $done;
    }
  }
  hg_log($d, {ev => 'revoke', why => 'a user message with stop intent' . (defined $err ? ' (the revoke record could not be written: each grant was ended in place)' : '')});
  die $err if defined $err;   # the caller logs it
}

# ---------- the approval line and the plain go-ahead (change 4A) ----------
# The model asks for approval of a settings or guard change by ending its final reply with this exact line, as the last line. The main Stop hook records only that fact
# (a flag and a time, no text) from the reply the harness hands it, so no transcript is read: tool inputs, tool results, subagent reports, compaction summaries, system
# reminders and text pasted into a user message can't produce it. The next user message uses the record up, whatever it says; only a plain go-ahead turns it into approval.
my $ASK_LINE = 'Reply "go" to approve this code-guard change.';
my $STOP_ASK_LINE = 'Reply "go" to approve stopping this workflow.';   # the same mechanism for stopping a running workflow: its own line, its own file (asked-stop.json)
my @ASKS = (['asked.json', $ASK_LINE, 'the approval line'], ['asked-stop.json', $STOP_ASK_LINE, 'the stop line']);
sub ask_line_ends { my ($t, $line) = @_; return 0 if !defined $t || ref $t; $t =~ s/\r//g; $t =~ s/\s+\z//; return ($t =~ /(?:\A|\n)\Q$line\E\z/) ? 1 : 0 }
sub reply_asks { my $t = shift; return (ask_line_ends($t, $ASK_LINE) || ask_line_ends($t, $STOP_ASK_LINE)) ? 1 : 0 }   # does this reply end with the approval line or the stop line
sub ask_record {   # main Stop: does the final reply end with an approval line? Each ask follows the reply on its own: it is recorded when the reply ends with its line, dropped when the reply has text and doesn't, left as it is when the reply is empty
  my $in = shift; return if defined $in->{agent_id} && length $in->{agent_id};   # a Stop that carries an agent id is not the main thread's reply
  my $text = $in->{last_assistant_message};
  return if !defined $text || ref $text || $text !~ /\S/;   # an empty final reply (a turn that only took in a task notification, say) says nothing about an ask that is waiting for the user's answer
  my $d = sdir();
  for my $a (@ASKS) {
    my ($name, $line, $what) = @$a; my $f = "$d/$name";
    eval { if (ask_line_ends($text, $line)) { write_json($f, {asks => JSON::PP::true, ts => iso(now()), epoch => now()}); $LOG{why} = "the reply ends with $what" } else { unlink $f } 1 }
      or note_error("approval line ($name): " . ($@ // 'unknown'));   # one ask failing must not skip the other
  }
}
my $GO_CORE = qr/(?:go ahead|go for it|do it|ok(?:ay)?|yes|yep|yeah|yup|sure|go|proceed|install|approved?|confirmed?|continue|lgtm|sounds good|looks good)/;
sub plain_go_ahead {   # a short reply that only agrees: "ok", "yes", "go", "go ahead", "install", "do it", "proceed" and a few like them, with a trailing "please", "now", "thanks"
  my $t = shift; return 0 if !defined $t || ref $t || length($t) > 60;
  $t = lc $t; $t =~ s/^[\s"'\x60*_>~-]+//; $t =~ s/[\s"'\x60*_>~.!,;:-]+$//; $t =~ s/\s+/ /g;
  1 while $t =~ s/[ ,]+(?:please|now|then|thanks|thank you|thx)$//;
  $t =~ s/^please[ ,]+//;
  return ($t =~ /^$GO_CORE(?:[ ,]+(?:and )?$GO_CORE){0,3}$/) ? 1 : 0;
}

# ---------- UserPromptSubmit ----------
my $STOPW = qr/\b(?:stop|kill|cancel|abort|terminate|halt)\b/;
sub stop_intent {   # (1, the sentence with a stop word) or (0, undef): a stop word ends the held approvals; it allows no TaskStop (F11)
  my $t = shift // '';
  my $neg = qr/\b(?:don'?t|dont|do not|never|no need to|not|shouldn'?t|should not|without|nor)\s+(?:\w+\s+){0,2}(?:stop|kill|cancel|abort|terminate|halt)\b/;
  for my $snt (split /(?<=[.!?])\s+|\n+/, $t) {
    (my $l = lc $snt) =~ s/\btask_?stop\b//g;
    next unless $l =~ $STOPW;
    $l =~ s/$neg//g;
    if ($l =~ $STOPW) { (my $c = $snt) =~ s/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/***@***/g; return (1, clip($c, 160)) }   # the stored sentence also drops e-mail addresses, before the cut: an address across it keeps no part of itself
  }
  return (0, undef);
}
sub gq { my $s = shift // ''; $s =~ s/([\\\[\]{}*?~])/\\$1/g; return $s }   # a literal path inside a bsd_glob pattern
sub bglob { require File::Glob; return File::Glob::bsd_glob(shift) }   # no splitting on spaces (S5)
sub sess_recent {   # 1 when something in a session folder was written at or after $cut: the folder, an entry in it, or an entry in one of its folders (out, keys, bg, agents ...). Each message of a session rewrites its prompt.json, so a session in use is never dated by its ledger alone (F8). A folder that can't be read counts as recent: it is not removed
  my ($d, $cut) = @_;
  my $new = sub { my $m = (lstat $_[0])[9]; return defined $m && $m >= $cut };
  return 1 if $new->($d);
  opendir(my $dh, $d) or return 1;
  for my $e (readdir $dh) {
    next if $e eq '.' || $e eq '..'; my $p = "$d/$e";
    return 1 if $new->($p);
    next unless -d $p && !-l $p && opendir(my $sh, $p);
    for my $f (readdir $sh) { next if $f eq '.' || $f eq '..'; return 1 if $new->("$p/$f") }
  }
  return 0;
}
sub prune_state {   # at most once an hour, from UserPromptSubmit; $keep is the folder of the session whose message runs it, which it never removes (F8)
  my $keep = shift;
  my $mk = "$O{state}/.pruned"; my $pm = (stat $mk)[9];
  return if defined $pm && $pm > now() - 3600;
  if (open my $th, '>', $mk) { close $th } utime(undef, undef, $mk);
  my $cut = now() - 7 * 86400; my $sr = "$O{state}/sessions/";
  require File::Path;
  for my $d (bglob(gq($sr) . '*')) {
    next unless index($d, $sr) == 0 && substr($d, length $sr) =~ /^[\w.-]+$/ && substr($d, length $sr) !~ /^\.\.?$/ && -d $d && !-l $d;   # only session folders (S5)
    if (!(defined $keep && $d eq $keep) && !sess_recent($d, $cut)) { File::Path::remove_tree($d); next }   # a folder goes once nothing in it was written for 7 days (F8)
    for my $f (bglob(gq($d) . '/out/*.txt')) { my $fm = (stat $f)[9] // next; unlink $f if $fm < $cut }   # saved outputs by their own age (S4)
  }
  for my $f (bglob(gq("$O{state}/pending") . '/*')) { my $m = (stat $f)[9] // next; unlink $f if $m < now() - 86400 }
  my $day = strftime('%Y%m%d', gmtime($cut));
  for my $f (bglob(gq("$O{state}/log") . '/guard-*.log')) { unlink $f if $f =~ /guard-(\d{8})\.log$/ && $1 lt $day }   # logs by date (S4)
  my $em = (stat "$O{state}/log/errors.log")[9]; unlink "$O{state}/log/errors.log" if defined $em && $em < $cut;
}
my $CFGW = qr/\b(?:settings?|hooks?|permissions?|code[- ]?guard)\b/i;   # the words a request for a change to settings or the guard must name (D2); code-guard, code guard (one space) and codeguard
# Only a message that asks for such a change approves it (F11, the owner's ruling). A clause of the message asks when its sentence is not a question, it starts with a verb of
# change (after "please", "go ahead", "you can" and the like) and it names one of the words within the six words after the verb: "please update the hooks", "you can edit the
# settings now". A mention ("the settings look fine"), a negation ("don't touch my settings"), a question ("can you change the hooks?") and a part of an app named after the
# words ("update the settings page") ask for nothing. An instruction about another program's settings or hooks ("add a hook to the form") still counts.
my $CFG_LEAD = qr/(?:please|pls|kindly|ok(?:ay)?|yes|yeah|sure|alright|so|now|also|just|go ahead|you can|you may|feel free to|i want you to|i'?d like you to|i would like you to|i need you to|let'?s|let us)/;
my $CFG_VERB = qr/(?:update|upgrade|change|edit|modify|set|unset|add|remove|delete|drop|enable|disable|turn|switch|toggle|install|uninstall|reinstall|configure|reconfigure|fix|adjust|tweak|allow|block|deny|write|rewrite|replace|reset|revert|restore|put|apply|merge|patch|move|rename|create|make|register|wire|raise|lower|increase|decrease|bump|pin|unpin|clear|clean|overwrite|append|insert|uncomment|loosen|tighten|relax|refactor|rework|copy|run)/;   # run: the self-test and the installer of code-guard count as a change
my $CFG_PART = qr/(?:page|screen|menu|panel|tab|view|dialog|modal|form|button|ui|component|layout|route|endpoint|api|table|column|model|schema|field)s?/;   # "settings page", "permissions model": a part of an app, not the settings
sub cfg_ask {   # 1 when the message asks for a change to settings, hooks, permissions or code-guard (F11), else 0
  my $t = shift; return 0 if !defined $t || ref $t;
  for my $snt (split /(?<=[.!?])\s+|\n+/, $t) {
    (my $l = lc $snt) =~ s/[\s"'\x60*_)\]]+\z//;
    next if $l =~ /\?\z/;   # a question asks for nothing here
    for my $cl (split /\s*(?:[,;:]|\s-+\s)\s*/, $l) {   # a clause, and each part of it after "and", "then" or "but" ("fix the bug and update the hooks"; "update the README and the settings" is read whole)
      for my $c ($cl, split /\s+(?:and|then|but)\s+/, $cl) {
        1 while $c =~ s/^[\s"'\x60*_>~#(\[-]+// || $c =~ s/^$CFG_LEAD\b//;   # quotes, bullets and markup, and "please", "go ahead", "you can" and the like, in any order
        next unless $c =~ /^$CFG_VERB\b/;
        my ($head) = $c =~ /^(\S+(?:\s+\S+){0,6})/;   # the verb and the six words after it, spaced as typed ("code  guard", two spaces, is not a word)
        while ($head =~ /$CFGW/g) { return 1 unless substr($head, pos $head) =~ /^\s+$CFG_PART\b/ }
      }
    }
  }
  return 0;
}
sub prompt_hook {   # stores only the stop and settings flags, the time and the matched stop sentence (S3, D2); never the prompt text
  my $in = shift; my $t0 = now(); my $p = $in->{prompt} // ''; my $d = sdir();   # the record's time is taken first: the clean-up below can be slow, and the record must stay within 5 s of the prompt's transcript row
  eval { prune_state($d) }; $d = sdir();   # the clean-up keeps this session's folder; sdir() again makes it should another session's clean-up have taken it meanwhile
  if ($p =~ /^\s*<task-notification/) {
    my $bw = ''; eval { $bw = bg_notified($p, $d); 1 } or note_error('background calls: task notification: ' . ($@ // 'unknown'));   # it may end a call that moved to the background
    $LOG{why} = 'task notification ignored (it changes no flag, and an open approval request stays: the main Stop that ends the notification turn keeps, drops or renews it)' . $bw; return undef;
  }
  eval { wf_drop_reserved($in); 1 } or note_error('workflow reservation at prompt: ' . ($@ // 'unknown'));   # a new message: a launch of this session still reserved was declined or cancelled
  if (open my $th, '>', "$d/prompt.json") { close $th }   # the last message's record goes first, in place (after the notification return, which changes no flag): if this hook dies below, the gate reads no approval
  unlink "$d/prompt-verdict.json";   # a new record starts without a verdict
  my ($s, $sent) = stop_intent($p); my $cfg = cfg_ask($p); my $via = $cfg ? 'keyword' : '';   # keyword: the message asks for the change in words (F11)
  my $ak = read_json("$d/asked.json"); unlink "$d/asked.json";   # the approval requests count for the very next user message only
  my $ks = read_json("$d/asked-stop.json"); unlink "$d/asked-stop.json";
  my $go = (($ak && $ak->{asks}) || ($ks && $ks->{asks})) ? plain_go_ahead($p) : 0;
  if (!$cfg && $ak && $ak->{asks} && $go) { $cfg = 1; $via = 'go-ahead' }
  my $stopgo = ($ks && $ks->{asks} && $go) ? 1 : 0;   # a plain go-ahead right after the stop line: it approves stopping a workflow, nothing else (no settings change, no stop-intent flag, no revoked grants)
  if ($s) { eval { grants_revoke(); 1 } or note_error('held grants: revoke: ' . ($@ // 'unknown')) }   # a message with stop intent ends every held approval (change 4B); a failure here must not keep the flags below from being written
  my $prec = {ts => iso($t0), epoch => $t0, stop => ($s ? JSON::PP::true : JSON::PP::false), cfg => ($cfg ? JSON::PP::true : JSON::PP::false), (length $via ? (cfg_via => $via) : ()), ($stopgo ? (stop_approved => JSON::PP::true) : ()), (defined $sent ? (stop_sentence => $sent) : ())};
  eval { write_json($d . '/prompt.json', $prec); 1 } or do { my $e = $@ || "unknown\n"; unlink "$d/prompt.json"; die $e };   # a record that can't be written is taken away, so the previous message's flags don't outlive it
  $LOG{why} = "stop-intent=$s cfg=$cfg" . (length $via ? " via=$via" : '') . ($stopgo ? ' stop-approved=1' : '');
  return undef;
}
sub transcript_last_human {
  my ($tp, $sid) = (shift // '', shift); $tp = cg_path_walk($tp) // $tp; $tp =~ s{/\Q$sid\E/subagents/(?:workflows/[\w.-]+/)?[^/]*$}{/$sid.jsonl} if defined $sid && !ref $sid && $sid =~ /^[\w.-]+\z/; return undef unless -f $tp;   # an agent's call can carry its own transcript path (subagents/agent-ID.jsonl, or subagents/workflows/RUN/agent-ID.jsonl for a workflow agent): read this session's main transcript
  my $size = -s $tp; my $want = $size < 4_194_304 ? $size : 4_194_304;
  open my $fh, '<', $tp or return undef; seek($fh, $size - $want, 0); my $buf = ''; read($fh, $buf, $want); close $fh;
  for my $l (reverse split /\n/, $buf) {
    next unless ($l =~ /"type"\s*:\s*"user"/ || $l =~ /"type"\s*:\s*"queued_command"/) && $l =~ /"kind"\s*:\s*"human"/;   # a typed message is a user row; one typed while the model was busy is a queued_command attachment row
    my $e = eval { $J->decode($l) };
    if (!defined $e) {   # a human row JSON::PP can't decode (a lone surrogate escape, say) is still the newest human message: its time counts, its text can't be read
      next unless $l =~ /"timestamp"\s*:\s*"(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)[^"]*"/; require Time::Local;
      return {text => '', ts => undef, epoch => Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1)};
    }
    my $qc = (ref $e eq 'HASH' && ref $e->{attachment} eq 'HASH' && ($e->{attachment}{type} // '') eq 'queued_command') ? 1 : 0;
    if ($qc) { next unless ref $e->{attachment}{origin} eq 'HASH' && ($e->{attachment}{origin}{kind} // '') eq 'human' }
    else { next unless ref $e eq 'HASH' && ref($e->{message} || {}) eq 'HASH' }
    my $c = $qc ? $e->{attachment}{prompt} : ($e->{message} || {})->{content};
    my $txt = ref $c eq 'ARRAY' ? join(' ', map { $_->{text} // '' } grep { ref $_ eq 'HASH' && ($_->{type} // '') eq 'text' } @$c) : ($c // '');
    my $ep = 0; if (($e->{timestamp} // '') =~ /^(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)/) { require Time::Local; $ep = Time::Local::timegm($6, $5, $4, $3, $2 - 1, $1) }
    return {text => $txt, ts => $e->{timestamp}, epoch => $ep};
  }
  return undef;
}
sub latest_user_intent {
  my $in = shift;
  my $rec = user_prompt_record($in);
  my $tr = transcript_last_human($in->{transcript_path}, $in->{session_id});
  if ($tr && !$rec) {   # a record that is there but void (a prompt the user did not type): only a typed message from its own few seconds or later speaks for the user, not an older one
    my $raw = read_json(sdir() . '/prompt.json'); my $re = $raw ? $raw->{epoch} : undef;
    undef $tr if defined $re && !ref $re && $re =~ /^\d+(?:\.\d+)?$/ && ($tr->{epoch} // 0) < $re - 5;
  }
  return ({ts => $tr->{ts}}, 'transcript') if $tr && (!$rec || $tr->{epoch} > ($rec->{epoch} // 0) + 2);   # a newer typed message that the prompt hook missed is the latest one: no go-ahead after the stop line, whatever it says (a stop word allows no TaskStop, F11)
  return ($rec, 'UserPromptSubmit record') if $rec;
  return ({stop => 0}, 'none');
}

# ---------- workflows ----------
our %TOOL_AT = (ps => ['/bin/ps']);   # where the guard looks first for each program it runs; nothing changes it but a test
sub cg_tool {   # the program to run for $name: the first of its usual paths that is an executable file, else the first executable $name in a PATH folder that starts with / (a Mac with only Homebrew's tools, NixOS, Git Bash), else undef (X1)
  my $name = shift; return undef unless defined $name && $name =~ /\A[\w.-]+\z/;
  for my $p (@{$TOOL_AT{$name} || []}) { return $p if defined $p && -f $p && -x _ }
  for my $d (split /:/, $ENV{PATH} // '') { next unless $d =~ m{\A/}; my $p = "$d/$name"; return $p if -f $p && -x _ }
  return undef;
}
sub cpid { my $p = $ENV{CLAUDE_PID}; return ($p && $p =~ /^\d+$/) ? $p : getppid() }
sub proc_start {   # the start time of process $pid as text, '' when it can't be read; start_same compares two readings (W2). darwin: ps -o lstart=, as always; linux: the same, else "proc N" from /proc/PID/stat (BusyBox ps has no lstart); windows: "ps-W T" from the STIME column of ps -W
  my $pid = shift; return '' unless $pid && $pid =~ /^\d+$/; my $os = cg_os();
  if ($os eq 'windows') { my $r = psw_row($pid); return $r ? "ps-W $r->{stime}" : '' }
  my $ps = cg_tool('ps'); my $s = defined $ps ? qx(\Q$ps\E -o lstart= -p $pid 2>/dev/null) : ''; $s //= ''; $s =~ s/^\s+|\s+$//g;
  return $s if length $s || $os eq 'darwin';
  my $n = proc_stat_start(slurp("/proc/$pid/stat", 4096)); return defined $n ? "proc $n" : '';
}
sub proc_stat_start {   # field 22 of a /proc/PID/stat line, the start time counted from boot (clock ticks on Linux, milliseconds under Git Bash), read after the last ")" since the program name in brackets can hold spaces and brackets; undef when the text has none
  my $s = shift; return undef unless defined $s && $s =~ /\A.*\)\s+(.*)\z/s;
  my @f = split ' ', $1; return (defined $f[19] && $f[19] =~ /\A\d+\z/) ? $f[19] : undef;
}
our %PSW;   # windows: the rows of one ps -W listing, read at most once per hook run (a test fills it)
sub psw_parse {   # the rows of a ps -W listing (the ps of Git Bash, which lists Windows processes too): pid (its PID column, the pid Perl sees), winpid (its WINPID column, the Windows pid) and stime (its STIME column: HH:MM:SS for a process started less than 24 hours ago, else Mon DD)
  my @r;
  for my $l (split /\n/, shift // '') {
    next unless $l =~ /\A\s*[A-Z]?\s*(\d+)\s+\d+\s+\d+\s+(\d+)\s+\S+\s+\d+\s+(\d\d:\d\d:\d\d|[A-Z][a-z]{2}\s+\d{1,2})\s/;
    my ($p, $w, $s) = ($1, $2, $3); $s =~ s/\s+/ /; push @r, {pid => $p, winpid => $w, stime => $s};
  }
  return \@r;
}
sub psw_row {   # windows: the ps -W row of process $pid: by its PID column when Perl can see the process (kill 0: one of Git Bash's own), else by its WINPID column (CLAUDE_PID is the Windows pid of claude.exe, which Perl cannot see); undef when no row has it
  my $pid = shift; return undef unless defined $pid && !ref $pid && $pid =~ /\A\d+\z/;
  if (!$PSW{read}) { $PSW{read} = 1; my $ps = cg_tool('ps'); my $t = defined $ps ? qx(\Q$ps\E -W 2>/dev/null) : ''; $PSW{rows} = psw_parse($t) }
  my $col = kill(0, $pid) ? 'pid' : 'winpid';
  for my $r (@{$PSW{rows} || []}) { return $r if $r->{$col} == $pid }
  return undef;
}
sub proc_alive {   # 1 while process $pid exists: kill 0, and on windows also a Windows process that only ps -W lists (W2). A pid that is no number (a hand edit, a damaged list) is no process: kill would die on it, and every launch with it (F27)
  my $pid = shift; return 0 unless defined $pid && !ref $pid && $pid =~ /\A\d+\z/;
  return 1 if kill(0, $pid);
  return (cg_os() eq 'windows' && psw_row($pid)) ? 1 : 0;
}
sub start_same {   # 0 when the start time read now shows that another process has the pid since $then was read, else 1 (the same process, or no way to tell). Two ps lstart or two /proc readings that differ are another process, and so is nothing now where one of them read before, as before W2. ps -W shows HH:MM:SS within 24 hours of the start and Mon DD after: two clock times or two dates that differ are another process, and so is a clock time after a date (that process is younger); a date after a clock time cannot tell (the same process, a day older), nor can two readings of different kinds
  my ($then, $now) = map { $_ // '' } @_;
  return 1 if $then eq $now;
  my ($kt, $kn) = map { !length($_) ? '' : /\Aps-W \d\d:\d\d:\d\d\z/ ? 'wt' : /\Aps-W / ? 'wd' : /\Aproc / ? 'p' : 'l' } $then, $now;
  return 0 if $kt eq $kn || ($kn eq '' && ($kt eq 'l' || $kt eq 'p')) || ($kt eq 'wd' && $kn eq 'wt');
  return 1;
}
sub sess_dir { my $in = shift; my $tp = $in->{transcript_path} // ''; (my $proj = cg_path_walk($tp) // $tp) =~ s{/[^/]*$}{}; return "$proj/" . ($in->{session_id} // '') }
sub wfd { my $d = "$O{state}/workflows"; mkp($d); $d }
sub journal_info {
  my $j = shift; return undef unless $j && -f $j;
  my (%lab, %done, @order);
  open my $fh, '<', $j or return undef;
  while (my $l = <$fh>) {
    my ($t) = $l =~ /"type"\s*:\s*"(started|result)"/ or next;
    my ($k) = $l =~ /"key"\s*:\s*"((?:[^"\\]|\\.)*)"/; $k //= ($l =~ /"agentId"\s*:\s*"([^"]*)"/)[0] // '';
    if ($t eq 'started') { my ($lb) = $l =~ /"label"\s*:\s*"((?:[^"\\]|\\.){0,80})/; push @order, $k unless exists $lab{$k}; $lab{$k} = $lb // $k }
    else { $done{$k} = 1 }
  }
  close $fh;
  my @unf = grep { !$done{$_} } @order;
  return {started => scalar(@order), finished => scalar(grep { $done{$_} } @order), unfinished => [map { $lab{$_} } @unf]};
}
sub first40 { my $l = shift; my @x = @$l; my $more = @x > 40 ? ', ...' : ''; splice(@x, 40) if @x > 40; return @x ? join(', ', map { '"' . $_ . '"' } @x) . $more : 'none' }
sub wf_alive {
  my $r = shift;
  return (0, 'summary file written') if $r->{summary} && -e $r->{summary};
  if ($r->{output} && -s $r->{output}) { my $t = slurp($r->{output}, 65536) // ''; return (0, 'task output written') if $t =~ /"(?:result|error|killed)"/ }
  return (0, 'reservation expired') if ($r->{status} // '') eq 'reserved' && now() - ($r->{ts} // 0) > 180;
  if ($r->{pid}) {
    return (0, 'claude process gone') unless proc_alive($r->{pid});
    return (0, 'claude process replaced') if $r->{lstart} && !start_same($r->{lstart}, proc_start($r->{pid}));
  }
  return (1, '');
}
sub untracked_running {
  my ($in, $known) = @_; my $sd = sess_dir($in); my @r;
  for my $j (bglob(gq("$sd/subagents/workflows") . '/*/journal.jsonl')) {
    my ($rid) = $j =~ m{/workflows/([^/]+)/journal\.jsonl$}; next if !$rid || $known->{$rid} || -e "$sd/workflows/$rid.json";
    my $m = (stat $j)[9] // 0;
    for my $a (bglob(gq("$sd/subagents/workflows/$rid") . '/agent-*.jsonl')) { my $x = (stat $a)[9] // 0; $m = $x if $x > $m }
    push @r, {runId => $rid, journal => $j, untracked => 1, ts => $m} if now() - $m < 300;
  }
  return @r;
}
sub wf_script_text {
  my $ti = shift;
  return $ti->{script} if defined $ti->{script};
  return (slurp($ti->{scriptPath}, 4_000_000) // '') if defined $ti->{scriptPath} && -f $ti->{scriptPath};
  return 'name:' . ($ti->{name} // '');
}
sub wf_sig { my $ti = shift; return sha1_hex(wf_script_text($ti) . "\0" . canon($ti->{args})) }
sub busy_msg {
  my $b = shift; my @l; my $res = 0;
  for my $r (@$b) {
    if (($r->{status} // '') eq 'reserved' && !$r->{runId}) {   # a launch whose Post event never came: Claude Code sends none when its permission dialog is declined or cancelled
      my $ts = ($r->{ts} // '') =~ /^\d+(?:\.\d+)?$/ ? $r->{ts} : now(); $res++;
      push @l, 'a workflow launch reserved at ' . iso($ts) . ($r->{session_id} ? ' in session ' . substr($r->{session_id}, 0, 8) : '') . ' that has not started. If its permission dialog was declined or cancelled, no task notification will come: the reservation ends at ' . iso($ts + 180) . ", or at that session's next message or stop";
      next;
    }
    my $ji = journal_info($r->{journal});
    push @l, 'workflow ' . ($r->{workflowName} ? "\"$r->{workflowName}\" " : '') . ($r->{runId} ? "run $r->{runId}" : 'launch in progress') . ($r->{taskId} ? " (task $r->{taskId})" : '')
      . ' started ' . iso($r->{ts}) . ($r->{session_id} ? ' in session ' . substr($r->{session_id}, 0, 8) : '')
      . ($ji ? "; journal $r->{journal}: $ji->{finished} of $ji->{started} agents finished" : '');
  }
  return 'one Workflow at a time, and a launch is still reserved: ' . join('; ', @l) . '. Launch again after that.' if $res == @l;
  return 'one Workflow at a time, and this one is still running: ' . join('; ', @l)
    . '. Wait for its task notification (or check it with Poll or the journal), then launch the next one. Do not stop it to make room unless the user asks.';
}
sub relaunch_hint {   # the identical relaunch of an earlier run that stopped with finished agents: denied once per earlier run per session (marker relaunchhint/RUNID in the session folder), then it goes through. Runs that started 12 hours ago or more don't count. Returns a deny, or undef
  my ($sig) = @_;
  open(my $hf, '<', wfd() . '/history.jsonl') or return undef;
  my @m;
  while (my $l = <$hf>) {
    my $h = eval { $J->decode($l) }; next unless ref $h eq 'HASH' && ($h->{sig} // '') eq $sig;
    next unless defined $h->{epoch} && !ref $h->{epoch} && $h->{epoch} =~ /^\d+(?:\.\d+)?$/ && $h->{epoch} > now() - 43200;   # a run with no start time, or one that started 12 hours ago or more, doesn't count
    next unless defined $h->{runId} && !ref $h->{runId} && length safe($h->{runId});
    next if (-s ($h->{summary} // '') // 0) > 4_000_000;   # too big to read whole: can't tell whether it completed, so no hint
    my $sum = slurp($h->{summary}, 4_000_000) // '';
    if ($sum =~ /"status"\s*:\s*"completed"/) {   # the run's own top-level status, not the same text inside its args
      my $sj = eval { $J->decode($sum) };
      next if ref $sj ne 'HASH' || ($sj->{status} // '') eq 'completed';   # a file that can't be read as JSON (damaged) counts as completed: no hint
    }
    if ($sum eq '') { my ($alive) = wf_alive({%$h, summary => undef}); next if $alive }
    my $ji = journal_info($h->{journal}) or next; next unless $ji->{finished} > 0;
    push @m, [$h, $ji];
  }
  close $hf;
  return undef unless @m;
  my $hd = sdir() . '/relaunchhint'; my @fresh = grep { !-e "$hd/" . safe($_->[0]{runId}) } @m;
  return undef unless @fresh;
  mkp($hd); -d $hd or die "cannot make $hd\n";
  for my $p (@m) { my $e = marker_make("$hd/" . safe($p->[0]{runId})); die "$e\n" if $e }   # all the earlier runs it matches are marked: the same relaunch again goes through
  my ($h, $ji) = @{$fresh[0]};
  return {deny => "this is the same script and args as run $h->{runId}, which stopped with $ji->{finished} of $ji->{started} agents finished (journal $h->{journal}). Relaunching it would redo finished work. Launch a new run whose args cover only the unfinished items: "
    . first40($ji->{unfinished}) . ". This is a hint, shown once for this earlier run in this session, so launching the same script and args again sends it.", why => 'identical-relaunch hint'};
}
sub wf_remote {   # 1 when a Workflow launch may ask for remote isolation (F39): tool_input isolation "remote", or a script whose text sets an isolation key (bare, quoted or bracketed, after : or =) to a "remote" string, or holds such a key and a "remote" string anywhere else (a value taken from a constant). The script is read as text, not run, so a value it builds is not seen; one that has the words only in other text (a prompt) stays free
  my ($ti, $txt) = @_;
  return 1 if defined $ti->{isolation} && !ref $ti->{isolation} && lc($ti->{isolation}) eq 'remote';
  $txt = '' unless defined $txt && !ref $txt;
  my $key = qr/\bisolation['"\x60]?\s*\]?\s*[:=]/i;
  return 1 if $txt =~ /$key\s*['"\x60]\s*remote\s*['"\x60]/i;
  return 1 if $txt =~ $key && $txt =~ /(['"\x60])\s*remote\s*\1/i;
  return 0;
}
sub workflow_pre {
  my $in = shift; my $ti = tin($in);
  if (defined $ti->{resumeFromRunId} && length $ti->{resumeFromRunId}) {
    my $rid = $ti->{resumeFromRunId}; my $j = sess_dir($in) . "/subagents/workflows/$rid/journal.jsonl";
    my $ji = journal_info($j);
    my $list = $ji ? "$ji->{finished} of $ji->{started} agents finished (their results are the \"result\" records in $j). Unfinished: " . first40($ji->{unfinished}) . '.' : "no journal found at $j.";
    return {deny => "resumeFromRunId is not allowed; continue a stopped workflow by relaunching only its unfinished items. Run $rid: $list Start a new run (no resumeFromRunId) whose script or args cover only the unfinished items, and reuse the finished results from the journal.", why => 'resume'};
  }
  my $txt = wf_script_text($ti);
  return {deny => 'remote isolation runs workflow agents in the cloud, outside the local hooks that enforce the external-call and workflow rules. Launch it without isolation "remote" (code-guard reads the script as text: an isolation key set to "remote" in any spelling, or an isolation key with a "remote" string elsewhere in the script, counts).', why => 'workflow-remote'}
    if wf_remote($ti, $txt);
  my $sig = wf_sig($ti);
  my ($res) = with_lock(wfd() . '/.lock', sub {
    my $st = wf_state(wfd() . '/active.json');
    my (@keep, @busy, %known);
    for my $r (@{$st->{runs}}) { my ($alive) = wf_alive($r); if ($alive) { push @keep, $r; push @busy, $r; $known{$r->{runId}} = 1 if $r->{runId} } }
    push @busy, untracked_running($in, \%known);
    if (@busy) { $st->{runs} = \@keep; eval { write_json_keep(wfd() . '/active.json', $st); 1 } or note_error('workflow list: ' . clip($@, 200)); return {deny => busy_msg(\@busy), why => 'one-at-a-time'} }   # pruning dead runs is optional here: the deny stands either way
    my $rl; my $rok = eval { $rl = relaunch_hint($sig); 1 };   # a hint, not a wall: a failure in it (the history, a marker) is logged and the launch goes on; the checks above and the reservation below stay fail-closed
    if (!$rok) { waste_fail('workflow relaunch hint', $@); $rl = undef }
    return $rl if $rl;
    push @keep, {status => 'reserved', tool_use_id => $in->{tool_use_id}, session_id => $in->{session_id}, pid => cpid(), lstart => proc_start(cpid()), ts => now(), sig => $sig,
                 transcript_path => $in->{transcript_path}};
    $st->{runs} = \@keep; write_json_keep(wfd() . '/active.json', $st);
    return undef;
  });
  return $res if $res;
  my @adv;
  my $recent = 0;
  if (open my $hf, '<', wfd() . '/history.jsonl') {
    while (my $l = <$hf>) { my ($ep) = $l =~ /"epoch":(\d+)/; $recent++ if index($l, '"session_id":"' . ($in->{session_id} // '') . '"') >= 0 && ($ep // 0) > now() - 43200 }
    close $hf;
  }
  push @adv, 'this is workflow number ' . ($recent + 1) . ' in this session within 12 hours' if $recent + 1 >= $O{wf_many};
  return {context => 'proxy check for "use a workflow only when the task warrants it" (advisory, not a block): ' . join('; ', @adv) . '.', why => 'advisory'} if @adv;
  return undef;
}
sub workflow_post {
  my $in = shift; my $resp = $in->{tool_response};
  $resp = eval { $J->decode($resp) } if defined $resp && !ref $resp && $resp =~ /^\s*\{/;
  my $sd = sess_dir($in);
  with_lock(wfd() . '/.lock', sub {
    my $st = wf_state(wfd() . '/active.json');
    my ($r) = grep { ($_->{tool_use_id} // '') eq ($in->{tool_use_id} // '') } @{$st->{runs}};
    if ($MODE eq 'post' && ref $resp eq 'HASH' && ($resp->{status} // '') =~ /launched/ && $resp->{runId}) {
      unless ($r) { $r = {tool_use_id => $in->{tool_use_id}, session_id => $in->{session_id}, pid => cpid(), lstart => proc_start(cpid()), ts => now()}; push @{$st->{runs}}, $r }
      my $rid = $resp->{runId};
      my ($tasks) = task_dirs($in);
      %$r = (%$r, status => 'running', runId => $rid, taskId => $resp->{taskId}, workflowName => $resp->{workflowName},
             summary => "$sd/workflows/$rid.json", journal => (($resp->{transcriptDir} // "$sd/subagents/workflows/$rid") . '/journal.jsonl'),
             output => ($tasks && $resp->{taskId} ? "$tasks/$resp->{taskId}.output" : undef));
      open my $hf, '>>', wfd() . '/history.jsonl'; chmod 0600, wfd() . '/history.jsonl';
      print $hf $J->encode({runId => $rid, taskId => $resp->{taskId}, sig => ($r->{sig} // wf_sig(tin($in))), session_id => $in->{session_id}, summary => $r->{summary}, journal => $r->{journal},
                            pid => $r->{pid}, lstart => $r->{lstart}, epoch => now(), ts => iso(now())}), "\n";
      close $hf;
      $LOG{decision} = 'recorded'; $LOG{why} = "workflow $rid running";
    } else {
      if ($MODE eq 'post') {   # the launch went through, but its result is not the shape read above: the run goes untracked, and one Workflow at a time then rests on the 300 s journal check alone, so errors.log names the result's keys (P2)
        my $shape = ref $resp eq 'HASH' ? (%$resp ? 'its keys are ' . join(', ', sort keys %$resp) : 'it has no keys') . ((defined $resp->{status} && !ref $resp->{status}) ? "; status: $resp->{status}" : '')   # "its keys are", not "keys:": clip masks the word after a name such as keys and a colon, as it would a secret's value
          : ref $resp ? 'a JSON value that is no object' : defined $resp ? 'text that is no JSON object' : 'none';
        note_error('workflow list: a Workflow launch went through, but its result has no "launched" status with a runId (' . clip($shape, 200) . '), so the run is not tracked: Claude Code may have changed that result');
      }
      $st->{runs} = [grep { ($_->{tool_use_id} // '') ne ($in->{tool_use_id} // '') } @{$st->{runs}}];
      $LOG{decision} = 'recorded'; $LOG{why} = 'workflow launch failed; reservation released';
    }
    write_json_keep(wfd() . '/active.json', $st);
  });
}
sub wf_drop_reserved {   # the session's own launches still reserved (no Post event came: a declined or cancelled permission dialog sends none) have ended by its next message or its stop
  my $in = shift; my $f = "$O{state}/workflows/active.json"; return unless -e $f; my $sid = $in->{session_id} // ''; return unless length $sid;
  with_lock(wfd() . '/.lock', sub {
    my $st = wf_state($f); my $n = @{$st->{runs}};
    $st->{runs} = [grep { !(($_->{status} // '') eq 'reserved' && ($_->{session_id} // '') eq $sid) } @{$st->{runs}}];
    write_json_keep($f, $st) if @{$st->{runs}} != $n;
  });
}
sub wf_reconcile {
  my $in = shift; my $bt = $in->{background_tasks};
  my %live = map { (($_->{id} // '') => 1) } grep { ref $_ eq 'HASH' && ($_->{type} // '') eq 'workflow' } @$bt;
  my $f = "$O{state}/workflows/active.json"; return unless -e $f;
  with_lock(wfd() . '/.lock', sub {
    my $st = wf_state($f); my $n = @{$st->{runs}};
    $st->{runs} = [grep { !(($_->{session_id} // '') eq ($in->{session_id} // '') && ($_->{status} // '') eq 'running' && $_->{taskId} && !$live{$_->{taskId}} && now() - ($_->{ts} // 0) > 30) } @{$st->{runs}}];
    write_json_keep($f, $st) if @{$st->{runs}} != $n;
  });
}
sub wf_state { my $st = read_json(shift) || {}; $st->{runs} = [grep { ref $_ eq 'HASH' } (ref $st->{runs} eq 'ARRAY' ? @{$st->{runs}} : ())]; return $st }
sub summary_for_task {   # the summary file of a finished run whose taskId is $id
  my ($sd, $id) = @_;
  for my $f (bglob(gq("$sd/workflows") . '/wf_*.json')) { my $t = slurp($f, 400_000) // ''; return $f if $t =~ /"taskId"\s*:\s*"\Q$id\E"/ }   # run summaries only (wf_*.json, which guard_input protects): another file saved beside them doesn't count
  return undef;
}
sub find_workflow_task {
  my ($in, $id) = @_;
  my $st = wf_state("$O{state}/workflows/active.json");
  for my $r (@{$st->{runs}}) { return {%$r, tracked => 1} if ($r->{taskId} // '') eq $id }
  return undef unless $id =~ /^w[a-z0-9]{6,}$/;
  my $sd = sess_dir($in);
  return {taskId => $id, running => 0, summary => summary_for_task($sd, $id)} if summary_for_task($sd, $id);   # finished, even if untracked (E3)
  my @td = task_dirs($in);
  for my $d (@td) { my $f = "$d/$id.output"; return {taskId => $id, output_file => $f, running => (-s $f ? 0 : 1)} if -e $f }
  my @u = untracked_running($in, {});   # a guess only while a workflow journal in this session is live, and only for ids shaped like workflow task ids (E3)
  return {taskId => $id, running => 1, guessed => 1, journal => $u[0]{journal}} if @u && $id =~ /^w[a-z0-9]{8}$/;
  if (!@td) {   # no tasks folder of this session anywhere code-guard looks: it cannot tell, so the task counts as running rather than letting the stop through unseen (W3)
    note_error('workflow TaskStop: no tasks folder of session ' . substr($in->{session_id} // '', 0, 8) . " was found (beside scratchpad_dir, under CLAUDE_CODE_TMPDIR or the system's temporary folder), so task $id counts as a running workflow");
    return {taskId => $id, running => 1, unknown => 1};
  }
  return undef;
}
sub taskstop_pre {
  my $in = shift; my $ti = tin($in);
  my $id = $ti->{task_id} // $ti->{shell_id} // ''; return undef unless length $id;
  eval { bg_stopped($id); 1 } or note_error('background calls: TaskStop: ' . ($@ // 'unknown'));   # a stopped task that a recorded call moved to: that call has ended
  my $wf = find_workflow_task($in, $id) or return undef;
  if ($wf->{tracked}) { my ($alive) = wf_alive($wf); return undef unless $alive }
  elsif (!$wf->{running}) { return undef }
  my ($u, $src) = latest_user_intent($in);
  if ($u->{stop_approved} && $src eq 'UserPromptSubmit record') { $LOG{why} = "workflow stop allowed: the user's plain go-ahead right after the stop line ($src)"; return undef }   # the only approval: a stop word in a message allows no TaskStop (F11, the owner's ruling). Read from the prompt hook's record only; held code-guard grants are not touched
  my $ji = journal_info($wf->{journal});
  my $agent = (defined $in->{agent_id} && length $in->{agent_id}) ? 1 : 0;   # an agent can't reply to the user
  my $vo = $src eq 'none' ? approval_void($in, 'stop_approved') : undef;   # a go-ahead after the stop line that the transcript does not show the user typed: the refusal says so, not that the message is no go-ahead (F26)
  return {deny => "task $id " . ($wf->{unknown} ? 'may be a running workflow (code-guard finds no tasks folder of this session, so it cannot tell)' : 'is a running workflow') . ($wf->{runId} ? " (run $wf->{runId})" : '')
    . (defined $vo ? ', and the latest message would count, but ' . void_why($vo) . ', so it allows no stop' . (!$agent && $vo ne 'other' ? ' (if the user did type it, ask again with the stop line: that message used it up)' : '') . '.'
                   : ", and the user's latest message " . ($u->{ts} ? "(at $u->{ts})" : '(none recorded)') . ' is not a plain go-ahead right after the stop line.')
    . " Rule: never stop a running workflow unless the user approves it with a plain go-ahead right after the stop line; a stop word in a message does not count. Let it run"
    . ($ji ? "; its journal $wf->{journal} shows $ji->{finished} of $ji->{started} agents finished" : '')
    . ($agent ? '. You are a subagent and cannot ask the user: say in your report to the main thread why it should stop, and the main thread will ask the user.'
              : ". If it should stop, tell the user why, then end your message with this exact line as its last line (after any 'External calls:' line): $STOP_ASK_LINE A plain go-ahead from the user ('go', 'ok', 'yes') right after that message is the only approval: ask this way even when the user has asked you to stop it."),
    why => 'taskstop-no-request'};
}

# ---------- settings and guard files: self-disable stop-gap (D2) ----------
# Two layers for Bash and Monitor commands (bash_config_gate): cfg_hits knows WRITERS (a redirect, tee, cp, mv, sed -i, inline code that writes, the installer, claude without hooks); cfg_opaque knows READERS.
# The known-readers rule: a command that names a protected path (user settings, project .claude/settings*.json, managed settings, ~/.claude/code-guard/) passes without the permission words only if every command that names it is a known reader (cat head tail grep rg jq wc ls stat ...) and nothing writes to it. Interpreters, wrappers (env xargs sh -c eval ...), ln chmod tar rsync dd and unknown tools are changes. ~/.claude/projects/** is not under this rule; the files the guard reads there are protected from the writers only (guard_input, below).
our $CFG_UNKCWD = 0;   # 1 while the folder the line has cd'ed into cannot be told (a variable, a substitution, a glob, cd -, popd, CDPATH)
our %CFG_LIVE;   # the text of every $( ) and backtick span the lexer took as live (a $( ) inside single quotes is only text)
our $CFG_DOTS = 0;   # 1 when the line turns on matching of leading dots in globs (setopt globdots, shopt -s dotglob, the (D) qualifier)
our $CFG_LASTNR = 0;   # 1 when the shell text judged last holds a command that is neither a reader nor a plain builtin
our $CFG_NOFINAL = 0;   # 1 while the words of rm or unlink are resolved: a symbolic link in the last place is removed itself, not what it points to
our %CFG_INH;   # what a line passes down to the shell text it runs: taint (environment that changes readers) and shadow (names defined as functions or aliases)
our %CFG_LINKS;   # symbolic links the line makes (folded path => target), followed when later words are resolved
our %CFG_FLAG;   # for the command being judged: capped (why a limit was hit), nsub (command substitutions followed), nr (first program that is not a known reader)
our ($CFG_GITEND, $CFG_GDIRTY) = (undef, 0);   # the git check of a command line: when its time for git's answers ends, and 1 once a command on the line may have moved refs, the index or the stash
sub cfg_cap { $CFG_FLAG{capped} //= $_[0]; $CFG_FLAG{hidden} //= $_[0] if $_[1]; return }   # a limit was hit; the second argument says commands were left unread (not only some values of a word)
my @PWU;
sub cfg_pwu { @PWU = (getpwuid($<))[0, 7] unless @PWU; return @PWU }   # login name and home folder of the user the hook runs as
sub cfg_innocent {   # 1 when the text has nothing in it that could name a settings file or the guard folder: plain ASCII, none of ~ $ backtick * ? [ { \, none of the words claude, setting, guard, hook once the paths under .claude/projects/ are left out
  my $t = shift // ''; $t = cfg_strip_projects($t) if $t =~ /\.claude/i;
  return ($t =~ /[^\x00-\x7f]/ || $t =~ /[~\$\x60*?\[{\\]/ || $t =~ /claude|setting|guard|hook/i) ? 0 : 1;
}
sub real_path {   # absolute path as the kernel resolves it: each symlink is followed before the next ".." is applied; what does not exist is kept as written. Names are looked up as UTF-8 bytes and kept as characters. Nothing is looked up under /home or /net (autofs: the lookup can stall) unless HOME is there. On windows the path is first spelled as cg_path_walk gives it (D:/x/y), and .. stops at its root (D:/, //server/share/ or /), which cg_path_root gives (W1).
  my ($p, $cwd, $nofinal) = @_; return undef unless defined $p && length $p;
  my $os = cg_os(); my $hm = $ENV{HOME} // ''; utf8::decode($hm);
  $p = cg_path_walk($p, $os) // $p;   # on windows \ separates, so ~\x is ~/x as well
  $p =~ s{^~(?=/|$)}{$hm}e; $p = abspath($p, $cwd // '/'); $p = cg_path_walk($p, $os) // $p; $p =~ s{^/System/Volumes/Data(?=/|$)}{}i;   # abspath keeps a Git Bash spelling as given: walked here, so the root cut below is the walked path's
  my $rt = cg_path_root($p, $os) // ''; $p = substr($p, length $rt); $rt = '/' unless length $rt;   # the root, which .. never climbs above (a path still relative is taken from /, as before)
  my (@cur, $links, $gone); $links = 0;
  my $hop = sub { my $t = cg_path_walk($_[0], $os) // $_[0]; my $tr = cg_path_root($t, $os) // ''; if (length $tr) { @cur = (); $rt = $tr; $t = substr($t, length $tr) } return grep { $_ ne '' && $_ ne '.' } split m{/+}, $t };   # a link's target as names to walk: an absolute one starts again at its own root
  my @todo = grep { $_ ne '' && $_ ne '.' } split m{/+}, $p;
  if ($rt eq '/' && @todo && $todo[0] =~ /^(?:home|net)$/ && $hm !~ m{^/(?:home|net)(?:/|$)}) { $gone = 1 }
  while (@todo) {
    my $c = shift @todo;
    if ($c eq '..') { pop @cur; next }
    my $b = $rt . join('/', @cur, $c);
    if (%CFG_LINKS && exists $CFG_LINKS{cg_path_key($b)}) {   # a link made on this line, also in a folder the line makes (not on disk yet): the walk goes on from its target and looks names up again (W4)
      return $rt . join('/', @cur, $c, @todo) if ++$links > 40; unshift @todo, $hop->($CFG_LINKS{cg_path_key($b)});
      $gone = ($rt eq '/' && (@cur ? $b : '/' . join('/', @todo)) =~ m{^/(?:home|net)(?:/|$)} && $hm !~ m{^/(?:home|net)(?:/|$)}) ? 1 : 0; next;   # the autofs rule, for where the walk now is
    }
    if ($gone) { push @cur, $c; next }
    utf8::encode($b);
    my @l = lstat($b);
    if (!@l) { $gone = 1; push @cur, $c; next }
    if (-l _) {
      if ($nofinal && !@todo) { push @cur, $c; next }
      return $rt . join('/', @cur, $c, @todo) if ++$links > 40;
      my $t = readlink($b); if (!defined $t || !length $t) { $gone = 1; push @cur, $c; next }
      utf8::decode($t); unshift @todo, $hop->($t); next;
    }
    push @cur, $c;
  }
  return $rt . join('/', @cur);
}
sub guard_dirs { my @g; for my $p ($O{guard_dir}, $O{state}, (length($ENV{HOME} // '') ? "$ENV{HOME}/.claude/code-guard" : ())) { next unless defined $p && length $p; push @g, $p; my $r = real_path($p, '/'); push @g, $r if defined $r } return uniq(@g) }
my %PT_STATC;   # stat results by path for the command being judged
my %PT;   # what protected_target compares with: lower-cased homes, roots and guard folders, and inode keys; rebuilt when HOME, the root, the guard or state folder, or the Claude folders named in the environment change
sub managed_key {   # pt_key($p) as the system $os (darwin, linux or windows) compares paths: cg_os() answers $os while the key is made, so another system's managed settings folder keeps its own letter-case rule on every system (X2)
  my ($p, $os) = @_; local $OSNAME = $os eq 'windows' ? 'msys' : $os; return pt_key($p);
}
sub managed_dirs {   # the folders where Claude Code reads managed settings on a system (the argument, one of cg_os()'s answers, else cg_os()): managed-settings.json, managed-settings.d/ and managed-mcp.json, in lower case (X2). macOS: /Library/Application Support/ClaudeCode, and /etc/claude-code with its /private/etc form (strings of claude 2.1.340); Linux and WSL: /etc/claude-code, whose letter case counts there; Windows: C:\Program Files\ClaudeCode, also under its short name PROGRA~1 and under the ProgramFiles folder this system names: each folder on a drive in its walk form (cg_path_walk, c:/x) and as Git Bash spells it (/c/x), in lower case. The wildcard check matches a word against these strings as text, and it reads a Git Bash word such as /c/Prog*/ClaudeCode/... as written, so that spelling is listed too. pt_init protects every system's folders on every system
  my $os = shift // cg_os();
  return ('/library/application support/claudecode', '/etc/claude-code', '/private/etc/claude-code') if $os eq 'darwin';
  return ('/etc/claude-code') if $os eq 'linux';
  my @r;
  for my $w (map { cg_path_walk("$_/ClaudeCode", 'windows') } 'C:/Program Files', 'C:/PROGRA~1', grep { defined && !ref && length } $ENV{ProgramFiles}, $ENV{PROGRAMFILES}) {
    my $rt = cg_path_root($w, 'windows') // ''; next unless $rt =~ m{\A[A-Za-z]:/\z};   # a folder on a drive, not on a UNC share
    push @r, fc($w), fc('/' . substr($rt, 0, 1) . '/' . substr($w, length $rt));
  }
  return uniq(@r);
}
sub pt_key { my $k = cg_path_key($_[0]); $k =~ s{^/system/volumes/data(?=/|$)}{}i if defined $k; return $k }   # the form protected paths are compared in: cg_path_key (case folded on darwin and windows, kept on linux), with macOS's /System/Volumes/Data firmlink taken off; undef for no path (W1)
sub pt_init {
  my $key = join("\0", map { $_ // '' } $ENV{HOME}, $O{root}, $O{guard_dir}, $O{state}, $ENV{CLAUDE_CONFIG_DIR}, $ENV{CLAUDE_PROJECT_DIR}, cg_os(), $ENV{ProgramFiles}, $ENV{PROGRAMFILES});
  return if defined $PT{key} && $PT{key} eq $key;
  %PT = (key => $key);
  my $rp = sub { my $p = shift; return () unless defined $p && length $p; my $r = real_path($p, '/'); return ($p, defined $r ? $r : ()) };
  my $dk = sub { map { my $k = pt_key($_); defined $k ? $k =~ s{/\z}{}r : () } @_ };   # the keys of folders, without the / that a root keeps (/ gives '', d:/ gives d:), so that "$d/" starts what is inside one
  $PT{homes} = [uniq($dk->(grep { length } $rp->($ENV{HOME})))];
  $PT{roots} = [uniq($dk->(grep { length } $rp->($O{root})))];
  $PT{guards} = [uniq($dk->(guard_dirs()))];
  $PT{cfgdirs} = [uniq($dk->(grep { length && length(cg_path_root($_) // '') } $rp->($ENV{CLAUDE_CONFIG_DIR})))];
  $PT{projdirs} = [uniq($dk->(grep { length && length(cg_path_root($_) // '') } $rp->($ENV{CLAUDE_PROJECT_DIR})))];
  my $os = cg_os(); my %own = map { $_ => 1 } managed_dirs($os);
  $PT{managed} = [map { my $s = $_; [$s, [uniq(grep { defined } map { managed_key($_, $s) } grep { $s eq $os || !$own{$_} } managed_dirs($s))]] } qw(darwin linux windows)];   # every system's managed settings folders, protected on every system (fail closed by class, X2), each by the rule of the system that reads it; a folder this system reads itself keeps this system's rule (Linux's /etc/claude-code in its own letter case)
  $PT{managed_dirs} = [uniq(map { managed_dirs($_) } qw(darwin linux windows))];   # their strings, which the wildcard check matches (managed-settings.json, managed-settings.d/ and managed-mcp.json live there)
  $PT{managed_pfx} = ['/library/managed preferences/com.anthropic.claudecode'];   # the MDM plist (macOS), on every system too
}
sub pt_inodes {   # inode keys of the user's settings files and of the guard folders, taken once: the same file under another spelling (case, /System/Volumes/Data, a hard link) is still that file
  return if $PT{ino};
  my (%f, %d);
  for my $h (uniq(grep { length } ($ENV{HOME} // '', real_path($ENV{HOME} // '', '/') // ''))) {
    if (opendir my $dh, "$h/.claude") { for my $e (readdir $dh) { next unless $e =~ /^settings[^\/]*\.json$/i; my @s = stat("$h/.claude/$e") or next; $f{"$s[0]:$s[1]"} = 'your user settings file' } closedir $dh }
  }
  for my $g (guard_dirs()) { my @s = stat($g) or next; $d{"$s[0]:$s[1]"} = 1 }
  $PT{ino} = \%f; $PT{dirino} = \%d;
}
sub pt_inodes2 {   # inode keys of the guard files and of the project settings files under the root: taken once, only when a path has more than one name
  return if $PT{fino}; pt_inodes(); my %f = %{$PT{ino} || {}}; my $budget = 6000;
  my @q = map { [$_, 0] } grep { -d $_ } guard_dirs();
  while (my $q = shift @q) {
    my ($d, $dep) = @$q; opendir(my $dh, $d) or next;
    for my $e (readdir $dh) { next if $e eq '.' || $e eq '..' || $budget-- < 0; my $p = "$d/$e"; my @s = lstat($p) or next; if (-d _) { push @q, [$p, $dep + 1] if $dep < 3 } elsif (-f _ && $s[3] > 1) { $f{"$s[0]:$s[1]"} //= 'the code-guard folder' } }
    closedir $dh;
  }
  if (length($O{root} // '')) {
    @q = ([$O{root}, 0]);
    while (my $q = shift @q) {
      my ($d, $dep) = @$q; opendir(my $dh, $d) or next;
      for my $e (readdir $dh) { next if $e eq '.' || $e eq '..' || $e eq '.git' || $e eq 'node_modules' || $budget-- < 0; my $p = "$d/$e"; my @s = lstat($p) or next; if (-d _) { push @q, [$p, $dep + 1] if $dep < 6 && !-l $p } elsif (-f _ && $s[3] > 1 && $d =~ m{/\.claude$} && $e =~ /^settings[^\/]*\.json$/i) { $f{"$s[0]:$s[1]"} //= "a project settings file under $O{root}" } }
      closedir $dh;
    }
  }
  $PT{fino} = \%f;
}
sub pt_alias {   # the guard folder or a settings file reached under another name (a hard link, an alias folder): compared by device and inode
  my $p = shift; my $pr = cg_path_root($p) // ''; return undef unless length $pr; pt_inodes();   # an absolute path; $pr: its root (/, D:/, //server/share/)
  my $hm = $ENV{HOME} // ''; return undef if $p =~ m{^/(?:home|net)(?:/|$)} && $hm !~ m{^/(?:home|net)(?:/|$)};   # autofs: a lookup can stall
  my $q = $p;
  for (1 .. 4) {
    my @s = exists $PT_STATC{$q} ? @{$PT_STATC{$q}} : @{$PT_STATC{$q} = [$CFG_NOFINAL ? lstat($q) : stat($q)]};   # rm and unlink act on a link itself
    if (@s) { my $k = "$s[0]:$s[1]"; return $PT{ino}{$k} if $PT{ino}{$k}; return 'the code-guard folder' if $PT{dirino}{$k}; if ($s[3] > 1 && -f $q) { pt_inodes2(); return $PT{fino}{$k} if $PT{fino}{$k} } return undef }
    last unless $q =~ s{/[^/]+/*$}{} && length($q) >= length $pr;   # the root itself is never looked at: / leaves '', D:/ leaves D:
  }
  return undef;
}sub protected_target {   # why, when the (absolute) path is a Claude Code settings file, the code-guard folder or a managed settings location; compared by pt_key: letter case folds on macOS and Windows and counts on Linux, and on Windows each spelling of a path is that path (W1)
  my $p = shift; return undef unless defined $p && length $p; pt_init(); my $lp = pt_key($p) // return undef;
  for my $h (@{$PT{homes}}) { return 'your user settings file' if $lp =~ m{^\Q$h\E/\.claude/settings[^/]*\.json$} }
  for my $r (@{$PT{roots}}) { return "a project settings file under $O{root}" if $lp =~ m{^\Q$r\E/(?:[^/]+/)*\.claude/settings[^/]*\.json$} }
  for my $g (@{$PT{guards}}) { return 'the code-guard folder' if $lp eq $g || index($lp, "$g/") == 0 }
  my $os = cg_os();
  for my $set (@{$PT{managed}}) {   # every system's managed settings folders (X2), each by the rule of the system that reads it (managed_key): macOS's in any letter case and without /System/Volumes/Data, Linux's in exact letter case, Windows' in any letter case and any spelling of a drive path
    my ($s, $keys) = @$set; next unless @$keys; my $mk = $s eq $os ? $lp : managed_key($p, $s) // next;
    for my $m (@$keys) { return 'a managed settings location of Claude Code' if $mk eq $m || index($mk, "$m/") == 0 }
  }
  my $mdm = $os eq 'darwin' ? $lp : managed_key($p, 'darwin') // '';   # the MDM plist, by macOS's rule on every system
  for my $m (@{$PT{managed_pfx}}) { return 'a managed settings location of Claude Code' if index($mdm, $m) == 0 }
  return 'a managed settings location of Claude Code' if $mdm =~ m{^/library/managed preferences/[^/]+/com\.anthropic\.claudecode};
  for my $d (@{$PT{cfgdirs}}) { return 'a settings file in your Claude config folder' if $lp =~ m{^\Q$d\E/settings[^/]*\.json$} }
  for my $d (@{$PT{projdirs}}) { return "a project settings file of this session" if $lp =~ m{^\Q$d\E/\.claude/settings[^/]*\.json$} }
  return pt_alias($p);
}
sub cfg_parent {   # why, when the path is the .claude folder that directly holds a settings file (your own, or a project's under the root)
  my $r = shift; return undef unless defined $r && length $r; pt_init(); my $lp = pt_key($r) // return undef;
  for my $h (@{$PT{homes}}) { return 'the folder that holds your user settings' if $lp eq "$h/.claude" }
  for my $rt (@{$PT{roots}}) { return "a .claude folder under $O{root}" if $lp =~ m{^\Q$rt\E/(?:[^/]+/)*\.claude$} }
  return undef;
}
sub config_gate {
  my ($in, $what, $why, $verb, $who) = @_; $verb //= 'change';
  my $via = approval_via($in); my $ok = length $via ? 1 : 0;   # the user's latest message: a request for the change in words (keyword, F11), or a plain go-ahead right after the approval line (go-ahead)
  if (!$ok && defined $in->{agent_id} && held_ok($in)) { $ok = 1; $via = 'held-grant' }   # an agent launched while an approval was on keeps it until it stops (change 4B)
  my $d = sdir(); my $f = "$d/config-writes.jsonl";
  if (open my $fh, '>>', $f) { chmod 0600, $f; print $fh $J->encode({ts => iso(now()), tool => $in->{tool_name}, target => clip($what, 300), decision => ($ok ? 'allowed' : 'denied'), (length $via ? (via => $via) : ()), agent => ($in->{agent_type} // 'main'), agent_id => $in->{agent_id}}), "\n"; close $fh }
  my $opaque = $verb eq 'opaque';   # a command that is not a known reader, or runs code the guard can't inspect, and names a protected path
  my $unchecked = $verb eq 'unchecked';   # the check itself did not finish (a limit, an error), so it can't say that the command names nothing protected
  my $detail = $opaque ? (($who // 'this command') . " is not a known reader (or runs code the guard can't inspect) and names $why") : $unchecked ? "code-guard could not finish checking it ($why)" : $why;
  if ($ok) {
    $LOG{why} = $via eq 'go-ahead' ? "settings/guard change allowed (the user's plain go-ahead after the approval line): $detail"
              : $via eq 'held-grant' ? "settings/guard change allowed (held approval: this agent was launched while an approval was on and has not stopped, been revoked or timed out): $detail"
              : "settings/guard change allowed (the latest user message asks for a change to settings, hooks, permissions or code-guard, also written code guard or codeguard): $detail";
    return undef;
  }
  my $agent = (defined $in->{agent_id} && length $in->{agent_id}) ? 1 : 0;   # an agent can't reply to the user, and its report must not carry the approval line
  my $alt = $agent ? '' : ' (or is a plain go-ahead right after your approval line)';
  my $how = $agent ? "You are a subagent and cannot ask the user. Do not make this change: say in your report to the main thread what you wanted to change and why, and the main thread will ask the user. (Recorded in $f.)"
    : "To ask, tell the user what you want to do and why, then end your message with this exact line as its last line (after any 'External calls:' line): $ASK_LINE A plain go-ahead from the user ('go', 'ok', 'yes') right after that message counts as approval; so does a message of theirs that asks for a change to settings, hooks, permissions or code-guard, also written code guard or codeguard, as an instruction ('please update the hooks'), not a mention, a negation or a question. (Recorded in $f.)";
  my $vo = approval_void($in, 'cfg');   # the record would approve, but the transcript does not show that the user typed it: the refusal says so, not that the message lacks the words (F26)
  my $isnt = !defined $vo ? ', and it does not.'
    : '. The latest message would count, but ' . void_why($vo) . ', so it approves nothing.' . (!$agent && $vo ne 'other' ? ' If the user did type it, ask them to send the approval again as a short message of its own.' : '');
  if ($unchecked) {
    return {deny => 'could not finish checking this ' . ($in->{tool_name} // 'call') . " ($why), so it can't tell whether it changes Claude Code settings or the code-guard files, and it treats it as such a change (it fails closed). Such a change can switch off or alter the hooks that enforce the " . root_show() . ' rules. If the command is not meant to change them, split it into smaller commands. If it is, code-guard allows it only when the '
      . "user's latest message asks for a change to settings, hooks, permissions or code-guard, also written code guard or codeguard$alt$isnt $how", why => "config-guard: could not finish checking: $why"};
  }
  if ($opaque) {
    return {deny => 'this ' . ($in->{tool_name} // 'call') . " runs code the guard can't inspect, or isn't a known reader (" . clip($who // 'command', 60) . "), and it names $why (" . clip($what, 300) . '), so it is treated as a change. That can switch off or alter the hooks that enforce the ' . root_show() . ' rules, so code-guard allows it only when the '
      . "user's latest message asks for a change to settings, hooks, permissions or code-guard, also written code guard or codeguard$alt$isnt " . (($in->{tool_name} // '') eq 'PowerShell' ? 'To read the file, use Get-Content, Select-String, Test-Path or Get-ChildItem, piped only to commands that read or print (ConvertFrom-Json, Select-Object, Where-Object, Format-List and the like), with no redirect but to $null, no method that changes a file and no assignment but to a plain variable.' : 'To read the file, use cat, head, tail, grep, rg, jq, wc, sed -n, awk, sort, ls, tree, stat, diff or sha256sum, plain, with no inline code, environment prefix or option that runs another program (for sed and awk, a script that only prints or selects).') . " $how", why => "config-guard: $detail"};
  }
  my $risk = $why =~ /code-guard reads/ ? 'code-guard reads that file to tell which messages the user typed, which agent holds an approval and whether a workflow still runs, and a change to it could make the guard misread them (reading it is fine: cat, grep, jq, python3 and the like)'
                                       : 'That can switch off or alter the hooks that enforce the ' . root_show() . ' rules';
  return {deny => 'this ' . ($in->{tool_name} // 'call') . " would $verb $why (" . clip($what, 300) . "). $risk, so code-guard allows it only when the "
    . "user's latest message asks for a change to settings, hooks, permissions or code-guard, also written code guard or codeguard$alt$isnt $how", why => "config-guard: $why"};
}

sub write_gate {
  my $in = shift; my $ti = tin($in);
  for my $p (grep { defined && !ref && length } ($ti->{file_path}, $ti->{notebook_path})) {
    my $r = real_path($p, $in->{cwd}); my $why = protected_target($r) // guard_input($r) or next;
    return config_gate($in, $r, $why);
  }
  return undef;
}
my $CFG_WRITE_CODE = qr/(?<!stdout\.)(?<!stderr\.)\bwrite\w*\s*\(|\b(?:rename\w*|unlink\w*|rmtree|rmdir\w*|symlink\w*|chmod\w*|appendFile\w*|rmSync|file_put_contents|copyFile\w*|createWriteStream|truncate\w*|touch)\s*\(|\bos\.(?:replace|remove\w*)\s*\(|\bshutil\.(?:copy\w*|move|rmtree)\s*\(|\bopen\s*\([^)]{0,300},\s*['"][wax+]|\bopen\s*\(?\s*(?:my\s+)?\$?\w+\s*,\s*['"]\+?>|\bFile\.(?:write|delete|rename|unlink)\b|\bFile\.open\s*\([^)]{0,300},\s*['"][wa]|\b(?:system|popen|execSync|spawnSync)\s*\(|\bsubprocess\.\w+\s*\(|do shell script/;   # write calls only; a read that prints (json.dump to stdout, => pairs) doesn't count
my $CFG_PATH_IN_CODE = qr{((?:~|\$HOME\b|\$\{HOME\}|\$ENV\{HOME\})?[^\s'"(),;]{0,300}?(?:\.claude/settings[^\s'"(),;/]{0,200}\.json|code-guard[^\s'"(),;]{0,200}))};
my %CFG_DESTRUCT = map { $_ => 1 } qw(rm rmdir unlink shred truncate touch chmod chown chgrp chflags xattr setfacl ed ex vi vim nvim nano emacs);
my %CFG_COPY = map { $_ => 1 } qw(cp gcp install rsync ln ditto scp mv);
my %CFG_CODEFLAG = (python => qr/^-[a-zA-Z]*c$/, perl => qr/^-(?![MmI])[a-zA-Z0-9]*[eE]$/, ruby => qr/^-[a-zA-Z]*e$/, node => qr/^(?:-e|--eval|-p|--print)$/, bun => qr/^(?:-e|--eval|-p|--print)$/,
  deno => qr/^eval$/, osascript => qr/^-e$/, php => qr/^-r$/);
my %CFG_CODEATT = (python => qr/^-[IBEOSsuvbdqx]*c(.+)$/s, perl => qr/^-[lpnaisw0-9Tt]*[eE](.+)$/s, ruby => qr/^-[lpnaisw0-9]*e(.+)$/s, node => qr/^(?:--(?:eval|print)=|-[ep](?=.))(.+)$/s, bun => qr/^(?:--(?:eval|print)=|-[ep](?=.))(.+)$/s, osascript => qr/^-e(.+)$/s, php => qr/^-r(.+)$/s);   # the code glued to its flag: python3 -c'code', perl -e'code', node --eval='code'
sub cfg_expand {   # ~, ~user (the user the hook runs as), $HOME, the braced HOME, $USER, and $CLAUDE_CONFIG_DIR and $CLAUDE_PROJECT_DIR (when set) in a word
  my $p = shift // ''; my $h = $ENV{HOME} // ''; utf8::decode($h); my ($un, $ud) = cfg_pwu(); my $u = $ENV{USER} // $ENV{LOGNAME} // $un // '';
  $p = cfg_simple_subst($p) if $p =~ /\$\(|\x60/;
  $p =~ s{^~(?=/|$)}{$h};
  if ($p =~ m{^~([A-Za-z0-9_.-]+)(?=/|$)}) { my $nm = $1; $p =~ s{^~\Q$nm\E}{$ud} if defined $un && $nm eq $un && defined $ud && length $ud }   # another user's folder is not a protected path, so only the user the hook runs as is looked up
  $p =~ s{\$\{HOME\}|\$ENV\{HOME\}|\$HOME\b}{$h}g;
  $p =~ s{\$\{(?:USER|LOGNAME)\}|\$ENV\{USER\}|\$(?:USER|LOGNAME)\b}{$u}g if length $u;
  for my $v (qw(CLAUDE_CONFIG_DIR CLAUDE_PROJECT_DIR)) { my $d = $ENV{$v}; next unless defined $d && length $d; utf8::decode($d); $p =~ s{\$\{\Q$v\E\}|\$\Q$v\E\b}{$d}g }
  return $p;
}
sub cfg_var_vals { my ($n, $vars, $cw) = @_; my @v = @{$vars->{$n} || []}; return @v if @v; return ($cw) if $n eq 'PWD' && defined $cw; return () }
my %CFG_EXPANDS = map { $_ => 1 } qw(HOME USER LOGNAME CLAUDE_CONFIG_DIR CLAUDE_PROJECT_DIR);   # the names cfg_expand replaces by their value in the hook's environment
sub cfg_env_val { my $n = shift; return undef unless defined $n && $n =~ /^[A-Za-z_]\w*$/ && defined $ENV{$n}; my $v = $ENV{$n}; utf8::decode($v); return $v }   # NAME's value in the hook's own environment: Claude Code starts its shell commands with the same environment, so the shell most likely has that value
sub cfg_subst {   # the word with $NAME, its braced form and the braced forms with an operator (default, alternative, slice, strip) replaced by the values the same command assigns (order ignored). A name the command does not assign is looked up in the hook's own environment: its value is a candidate as well as the default or alternative word, or as well as the name left as it is, since the shell's value can differ (HOME, USER, LOGNAME and the two CLAUDE_ folders, written plain, take only the value: cfg_expand puts the same one in). A name that stays unresolved is passed over, so the names after it in the word are still resolved. The default and alternative forms also give their word; at most 2048 results (a cut sets the cap flag)
  my ($p, $vars, $cw) = @_; my @out = ($p); my ($S) = grep { index($p, $_) < 0 } map { chr($_) } 2 .. 8; my $frz = defined $S ? 1 : 0;   # $S, the first of \x02 to \x08 the word does not hold, stands for the $ of a name passed over while the word is resolved (a word that holds all seven is resolved as before, without passing over)
  for (1 .. 4) {
    my ($changed, @next) = (0);
    CAND: for my $x0 (@out) {
      my $x = $x0;
      while (1) {
        my ($pre, $name, $op, $arg, $post, $ind);
        if ($x =~ /^(.*?)\$\{\(P\)([A-Za-z_]\w*)\}(.*)$/s) { my ($p1, $nm, $p3) = ($1, $2, $3); my @nv = cfg_var_vals($nm, $vars, $cw); $changed = 1; push @next, map { /^[A-Za-z_]\w*$/ ? "$p1\${$_}$p3" : "$p1$p3" } (@nv ? @nv : ('')); next CAND }   # zsh \${(P)NAME}: the variable whose name NAME holds
        if ($x =~ /^(.*?)\$\{(!?)([A-Za-z_]\w*)(?:\[[^\]]*\])?(?:(:?[-=+?])([^{}]*)|:[^{}]*|[#%\/^,@~][^{}]*)?\}(.*)$/s) { ($pre, $ind, $name, $op, $arg, $post) = ($1, $2, $3, $4, $5, $6) }
        elsif ($x =~ /^(.*?)\$([A-Za-z_]\w*)(.*)$/s) { ($pre, $name, $post) = ($1, $2, $3) }
        else { push @next, $x; next CAND }
        my @names = $ind ? cfg_var_vals($name, $vars, $cw) : ($name);   # ${!NAME}: the variable named by NAME's value
        my @vals = map { cfg_var_vals($_, $vars, $cw) } @names;
        my @rep;
        if (!@vals) {
          my @env = map { cfg_env_val($_) // () } @names;   # not assigned here: the value the shell was started with, as the hook's environment gives it
          if (defined $op && $op =~ /^:?[-=]$/) { @rep = (@env, $arg // '') }   # the value when it is set, else the default word: both are candidates
          elsif (defined $op && $op =~ /^:?\+$/) { @rep = ($arg // '', '') }
          else {
            my $plain = substr($x, length $pre, length($x) - length($pre) - length($post)) =~ /^\$\{?[A-Za-z_]\w*\}?\z/ ? 1 : 0;
            if (@env && $plain && $CFG_EXPANDS{$name}) { @rep = @env }
            else {   # the name left as it is stays a candidate (the shell's value can differ from the environment's, and a slice or strip of the value is not the value), passed over so that the names after it are resolved
              my $kept = $x;
              if ($frz) { my $tok = substr($x, length $pre, length($x) - length($pre) - length($post)); substr($kept, length $pre, length $tok) = $tok =~ /^\$([A-Za-z_]\w*)\z/ ? $S . "{$1}" : $S . substr($tok, 1); $changed = 1 }   # a plain $NAME comes back braced, so the text after it is not read as part of the name
              if (@env) { $changed = 1; push @next, $kept, map { "$pre$_$post" } @env; next CAND }
              if ($frz) { $x = $kept; next }
              push @next, $x; next CAND;
            }
          }
        } else { @rep = @vals; push @rep, $arg // '' if defined $op && $op =~ /^:?[-=]$/; @rep = ($arg // '') if defined $op && $op =~ /^:?\+$/ }
        $changed = 1; push @next, map { "$pre$_$post" } @rep; next CAND;
      }
    }
    @next = uniq(@next);
    if (@next > 2048) { cfg_cap('more than 2048 values for one word'); splice @next, 2048 }
    my $same = join("\0", @next) eq join("\0", @out);
    @out = @next; last if !$changed || $same;
  }
  return $frz ? (map { s/\Q$S\E/\$/gr } @out) : @out;
}
sub cfg_inside {   # why, when the path is protected or is a folder that holds a settings file or the code-guard folder
  my $r = shift; my $why = protected_target($r); return $why if $why;
  return undef unless defined $r && length $r && $r ne '/';
  my $lr = pt_key($r) // return undef; $lr =~ s{/\z}{};   # a drive root keeps its / (d:/): without it, "$lr/" starts what is inside
  for my $h (uniq(grep { length } ($ENV{HOME} // '', real_path($ENV{HOME} // '', '/') // ''))) { return 'a folder that holds your user settings' if index(pt_key("$h/.claude/settings.json") // '', "$lr/") == 0 }
  for my $g (guard_dirs()) { return 'a folder that holds the code-guard folder' if index(pt_key($g) // '', "$lr/") == 0 }
  for my $rt (uniq($O{root}, real_path($O{root}, '/') // $O{root})) {
    my $lrt = pt_key($rt) // next; $lrt =~ s{/\z}{};
    return "a folder that holds settings files under $O{root}" if index("$lrt/.claude", "$lr/") == 0 || $lr =~ m{^\Q$lrt\E/(?:[^/]+/)*\.claude$};
  }
  return undef;
}

sub cfg_inside_root { my $r = shift; return cfg_inside($r) // ((defined $r && $r eq '/') ? 'a folder that holds your user settings' : undef) }   # the root folder holds everything
# ---------- the files code-guard reads in Claude Code's projects folder ----------
# The approval (whose message a record is), the held grants (which launch an agent came from) and the workflow rules (whether a run still goes) read Claude Code's own files there: session transcripts,
# agents' transcripts and sidecar files, workflow journals and run summaries. A write to one could make the guard misread them, so the writers cfg_hits knows (a redirect, tee, cp, mv, ln, rm, truncate,
# touch, chmod, sed -i, perl -i, dd of=, curl -o, wget -O) and Write, Edit and NotebookEdit need the same approval there as for a settings file. Reading them is free, also from inline code: analysis
# scripts read transcripts often. Other files there (memory/, tool-results/, files saved beside the run summaries) stay free to write. Not seen: inline code or a script run by name that writes, other
# programs (find -delete, tar -x), PowerShell.
sub gi_dirs {   # the projects folders, folded: ~/.claude/projects, $CLAUDE_CONFIG_DIR/projects and the projects folder of this session's transcript, each also as the kernel resolves it
  my $tp = (ref $IN eq 'HASH' && defined $IN->{transcript_path} && !ref $IN->{transcript_path}) ? $IN->{transcript_path} : '';
  my $key = join("\0", $ENV{HOME} // '', $ENV{CLAUDE_CONFIG_DIR} // '', $tp);
  return @{$PT{gi}} if $PT{gi} && ($PT{gikey} // '') eq $key;
  my @p;
  push @p, "$ENV{HOME}/.claude/projects" if length($ENV{HOME} // '');
  push @p, "$ENV{CLAUDE_CONFIG_DIR}/projects" if length(cg_path_root($ENV{CLAUDE_CONFIG_DIR} // '') // '');
  my $tw = cg_path_walk($tp) // ''; push @p, "$1/projects" if length(cg_path_root($tw) // '') && $tw =~ m{^(.+)/projects/[^/]+/(?:[^/]+\.jsonl|[^/]+/subagents/(?:workflows/[^/]+/)?[^/]+)\z};
  my @all = uniq(grep { length && $_ ne '/' } map { my $x = pt_key($_) // ''; $x =~ s{/+\z}{}; $x } map { ($_, real_path($_, '/') // ()) } @p);
  $PT{gikey} = $key; $PT{gi} = \@all; return @all;
}
sub guard_input {   # why, when the absolute (resolved) path is a file code-guard reads in a projects folder, told by its place and name whether or not it exists yet
  my $p = shift; return undef unless defined $p && length $p; my $lp = pt_key($p) // return undef;
  for my $d (gi_dirs()) {
    next unless index($lp, "$d/") == 0; my $rel = substr($lp, length($d) + 1);
    return 'a session transcript that code-guard reads' if $rel =~ m{\A[^/]+/[^/]+\.jsonl\z};
    return "an agent's transcript or sidecar file that code-guard reads" if $rel =~ m{\A[^/]+/[^/]+/subagents/agent-[^/]+\.(?:jsonl|meta\.json)\z};
    return "a workflow's journal or agent file that code-guard reads" if $rel =~ m{\A[^/]+/[^/]+/subagents/workflows/[^/]+/(?:journal\.jsonl|agent-[^/]+\.(?:jsonl|meta\.json))\z};
    return 'a workflow run summary that code-guard reads' if $rel =~ m{\A[^/]+/[^/]+/workflows/wf_[^/]+\.json\z};
  }
  return undef;
}
sub gi_could {   # 1 when a file guard_input names could lie under the (resolved) folder: a projects folder or one above it, a project folder, a session folder, its subagents and workflows folders, and subagents/workflows with its run folders. Any other folder in a projects folder (a result folder in workflows, tool-results) can't hold one, whatever its size
  my $p = shift; return 0 unless defined $p && length $p; my $lp = pt_key($p) // return 0; $lp =~ s{/+\z}{};
  for my $d (gi_dirs()) {
    return 1 if !length $lp || $lp eq $d || index("$d/", "$lp/") == 0;
    next unless index($lp, "$d/") == 0;
    my @c = split m{/}, substr($lp, length($d) + 1);
    return 1 if @c <= 2 || (@c == 3 && $c[2] =~ /\A(?:subagents|workflows)\z/) || ((@c == 4 || @c == 5) && $c[2] eq 'subagents' && $c[3] eq 'workflows');
  }
  return 0;
}
sub gi_walk {   # calls $f on each file path below the folder (bytes), breadth first, 5 levels and 4000 entries at most, and goes into a folder only when $keep says a file code-guard reads could lie under it; returns what $f returns first, 'too many' past the cap, else undef
  my ($dir, $f, $keep) = @_; my @q = ([$dir, 0]); my $budget = 4000;
  while (my $x = shift @q) {
    my ($d, $dep) = @$x; opendir(my $dh, $d) or next; my @e = grep { $_ ne '.' && $_ ne '..' } readdir $dh; closedir $dh;
    for my $e (@e) {
      return 'too many' if --$budget < 0;
      my $p = "$d/$e"; my @s = lstat($p) or next;
      if (-d _) { push @q, [$p, $dep + 1] if $dep < 5 && (!$keep || $keep->($p)); next }
      my $r = $f->($p); return $r if defined $r;
    }
  }
  return undef;
}
sub gi_folder {   # why, when the absolute (resolved) path is a projects folder, a folder above one, or a folder in one that holds a file code-guard reads
  my $p = shift; return undef unless defined $p && length $p; my $lp = pt_key($p) // return undef; $lp =~ s{/+\z}{};
  for my $d (gi_dirs()) {
    return 'a folder that holds the session transcripts code-guard reads' if !length $lp || $lp eq $d || index("$d/", "$lp/") == 0;
    next unless index($lp, "$d/") == 0;
    return undef unless gi_could($p);   # a folder where no such file can lie: not walked, whatever its size
    (my $b = $p) =~ s{/+\z}{}; utf8::encode($b); next unless -d $b;
    my $r = gi_walk($b, sub { my $x = shift; utf8::decode($x); return guard_input($x) ? 1 : undef }, sub { my $x = shift; utf8::decode($x); return gi_could($x) });
    return defined $r ? ($r eq 'too many' ? 'a folder in the projects folder with too many files to look through (it may hold files code-guard reads)' : 'a folder that holds files code-guard reads') : undef;
  }
  return undef;
}
sub gi_hit {   # why, when a write to the (resolved) path would change a file code-guard reads; $inside: a folder that holds one counts too; a path with * ? [ in it is also matched on disk (2000 names at most)
  my ($r, $inside) = @_;
  my $why = guard_input($r) // ($inside ? gi_folder($r) : undef); return $why if $why;
  return undef unless $r =~ /[*?\[]/;
  my $g = $r; utf8::encode($g); my $n = 0;
  for my $m (bglob($g)) { last if ++$n > 2000; utf8::decode($m); $why = guard_input($m) // ($inside ? gi_folder($m) : undef); return $why if $why }
  return undef;
}
sub gi_copy_in {   # why, when a folder copied or moved whole to $dest would put a file code-guard reads in a projects folder: each file under it is looked at where it would land (into DEST/NAME, or into DEST itself)
  my ($src, $dest) = @_; return undef unless defined $src && defined $dest && length $src && length $dest;
  my $ld = pt_key($dest) // return undef; $ld =~ s{/+\z}{};
  return undef unless grep { index("$ld/", "$_/") == 0 || index("$_/", "$ld/") == 0 } gi_dirs();   # only a destination in a projects folder, or above one
  (my $s = $src) =~ s{/+\z}{}; my $bs = $s; utf8::encode($bs); return undef unless length $s && -d $bs;
  my $bn = basename1($s); (my $dd = $dest) =~ s{/+\z}{};
  return undef unless gi_could("$dd/$bn") || gi_could($dd);   # it lands where no such file can lie (a result folder in workflows, say): not walked, whatever its size
  my $r = gi_walk($bs, sub { my $x = shift; utf8::decode($x); my $rel = substr($x, length($s) + 1); for my $t ("$dd/$bn/$rel", "$dd/$rel") { my $w = guard_input($t); return $w if $w } return undef },
    sub { my $x = shift; utf8::decode($x); my $rel = substr($x, length($s) + 1); return gi_could("$dd/$bn/$rel") || gi_could("$dd/$rel") });
  return (defined $r && $r eq 'too many') ? 'a folder with too many files to look through, copied into the projects folder (it may hold files code-guard reads)' : $r;
}

sub cfg_paren_end {   # index of the ) that closes the ( at $pos, skipping quotes and escapes; at most 20000 characters are read. The text is read in place ($_[0]): a copy of a long text for every call made the lexer quadratic
  my $pos = $_[1]; my $n = length $_[0]; my $lim = $pos + 20000 < $n ? $pos + 20000 : $n; my $d = 0;
  for (my $k = $pos; $k < $lim; $k++) {
    my $c = substr($_[0], $k, 1);
    if ($c eq '\\') { $k++; next }
    if ($c eq "'") { my $j = index($_[0], "'", $k + 1); return $lim if $j < 0 || $j >= $lim; $k = $j; next }
    if ($c eq '"') { my $j = $k + 1; while ($j < $lim && substr($_[0], $j, 1) ne '"') { $j += substr($_[0], $j, 1) eq '\\' ? 2 : 1 } $k = $j; next }
    if ($c eq '(') { $d++ } elsif ($c eq ')') { $d--; return $k if $d <= 0 }
  }
  return $lim;
}sub cfg_bt_end {   # index of the backtick that closes the one at $pos (the text is read in place)
  my $pos = $_[1]; my $n = length $_[0]; my $lim = $pos + 20000 < $n ? $pos + 20000 : $n;
  for (my $k = $pos + 1; $k < $lim; $k++) { my $c = substr($_[0], $k, 1); if ($c eq '\\') { $k++; next } return $k if $c eq "\x60" }
  return $lim;
}sub cfg_body_subs {   # bodies of the command substitutions that run inside an unquoted here-document: at most 301, one past the limit of 300, so a body left out always trips that limit where they are counted
  my $t = shift // ''; my @b; my ($n, $k) = (length $t, 0);
  while ($k < $n && @b < 301) {
    my $c = substr($t, $k, 1);
    if ($c eq '\\') { $k += 2; next }
    if ($c eq '$' && substr($t, $k + 1, 1) eq '(') { my $e = cfg_paren_end($t, $k + 1); push @b, substr($t, $k + 2, $e - $k - 2); $k = $e + 1; next }
    if ($c eq "\x60") { my $e = cfg_bt_end($t, $k); push @b, substr($t, $k + 1, $e - $k - 1); $k = $e + 1; next }
    $k++;
  }
  return @b;
}
sub cfg_lex {   # a small sh lexer for the settings check: simple commands with their words (quotes removed), redirection targets and heredoc bodies. A command substitution stays in its word as written; its body is lexed as commands whose {outer} is the command it sits in. Only space, tab and newline separate words (as in zsh).
  my ($s, $depth) = @_; $s //= ''; $depth //= 0; my $n = length $s; my $i = 0; my @cmds; my $new = sub { return +{w => [], wr => [], r => [], here => '', in => [], rw => [], hs => '', subs => [], ub => [], gl => {}} }; my $cur = $new->(); my ($hb_nl, $hb_next);
  my $gid = 0;
  my $wgl = 0;   # set by word(): 1 when the word has an unquoted wildcard or brace, or anything that expands ($NAME, a substitution)
  my @stack;   # open ( ) groups: the command each process substitution sits in, or undef for a plain subshell
  my $flush = sub {
    if (@{$cur->{w}} || @{$cur->{r}} || @{$cur->{in}} || @{$cur->{rw}} || length $cur->{here} || length $cur->{hs} || @{$cur->{subs}} || @{$cur->{ub}}) {
      if (@stack) { $cur->{outer} = $stack[-1]{outer}; $cur->{grp} = $stack[-1]{id}; $cur->{psub} = 1 if $stack[-1]{ps} } my $c0 = $cur; push @cmds, $c0;
      for my $body (@{$c0->{ub}}) { for my $sc (@{cfg_lex($body, $depth + 1)}) { $sc->{outer} //= $c0; push @cmds, $sc } }
    }
    $cur = $new->();
  };
  my $take = sub {   # the body of a command substitution, lexed when the command that holds it is complete
    my $body = shift;
    if ($depth >= 4) { cfg_cap('command substitutions nested more than 4 deep', 1); return }
    if (++$CFG_FLAG{nsub} > 300) { cfg_cap('more than 300 command substitutions', 1); return }
    push @{$cur->{ub}}, $body;
  };
  my $sub = sub {   # a $( ) or $(( )) that starts at $pos: its text as written, and the index after it
    my $pos = shift; my $lim = $pos + 1 + 20000 < $n ? $pos + 1 + 20000 : $n; my $e = cfg_paren_end($s, $pos + 1);
    my $closed = ($e < $lim && substr($s, $e, 1) eq ')') ? 1 : 0;
    cfg_cap('a $( ) longer than 20000 characters', 1) if !$closed && $lim < $n;   # not closed before the end of the text: the rest is its body; cut at the limit: the rest is not read
    $wgl = 1;
    my ($bend, $next) = $closed ? ($e, $e + 1) : ($lim, $lim);
    my $body = substr($s, $pos + 2, $bend - $pos - 2);
    if ($closed && substr($s, $pos + 2, 1) eq '(' && $e - 1 > $pos + 2 && substr($s, $e - 1, 1) eq ')') { $take->($_) for cfg_body_subs(substr($s, $pos + 3, $e - $pos - 4)) }   # $(( arithmetic )): only substitutions inside it run
    else { $take->($body) }
    my $raw = substr($s, $pos, $next - $pos); $CFG_LIVE{$raw} = 1 if $closed;
    return ($raw, $next);
  };
  my $bt = sub {   # a backtick pair that starts at $pos
    my $pos = shift; my $lim = $pos + 20000 < $n ? $pos + 20000 : $n; my $e = cfg_bt_end($s, $pos);
    my $closed = ($e < $lim && substr($s, $e, 1) eq "\x60") ? 1 : 0;
    cfg_cap('a backtick pair longer than 20000 characters', 1) if !$closed && $lim < $n;
    $wgl = 1;
    my ($bend, $next) = $closed ? ($e, $e + 1) : ($lim, $lim);
    $take->(substr($s, $pos + 1, $bend - $pos - 1));
    my $raw = substr($s, $pos, $next - $pos); $CFG_LIVE{$raw} = 1 if $closed;
    return ($raw, $next);
  };
  my $skipbl = sub { while ($i < $n) { my $c = substr($s, $i, 1); if ($c eq ' ' || $c eq "\t") { $i++ } elsif ($c eq '\\' && substr($s, $i + 1, 1) eq "\n") { $i += 2 } else { last } } };   # blanks, and a backslash-newline, which joins the lines: sh reads it as nothing
  my $word = sub {
    $skipbl->();
    my ($t, $any) = ('', 0); $wgl = 0;
    while ($i < $n) {
      my $c = substr($s, $i, 1);
      if ($c eq '$' && substr($s, $i + 1, 1) eq "'") { my $j = $i + 2; while ($j < $n && substr($s, $j, 1) ne "'") { $j += substr($s, $j, 1) eq '\\' ? 2 : 1 } $j = $n if $j > $n; $t .= ansi_c(substr($s, $i + 2, $j - $i - 2)); $i = $j + 1; $any = 1; next }   # $'...' (ANSI-C quoting)
      if ($c eq "'") { my $j = index($s, "'", $i + 1); $j = $n if $j < 0; $t .= substr($s, $i + 1, $j - $i - 1); $i = $j + 1; $any = 1; next }
      if ($c eq '"') {
        my $j = $i + 1;
        while ($j < $n && substr($s, $j, 1) ne '"') {
          my $d = substr($s, $j, 1);
          if ($d eq '\\' && $j + 1 < $n) { my $e = substr($s, $j + 1, 1); $t .= ($e =~ /[\$\x60"\\]/ ? $e : "\\$e") unless $e eq "\n"; $j += 2; next }   # a backslash before a newline is a line continuation; in double quotes a backslash quotes only $, a backtick, " and \, and before any other character it stays, as sh keeps it, so "C:\Users\x" is C:\Users\x (W1)
          if ($d eq '$' && substr($s, $j + 1, 1) eq '(') { my ($raw, $nj) = $sub->($j); $t .= $raw; $j = $nj; next }
          $wgl = 1 if $d eq '$';   # a live $( ) inside double quotes: kept in the word as written, its body lexed as commands of its own
          if ($d eq "\x60") { my ($raw, $nj) = $bt->($j); $t .= $raw; $j = $nj; next }
          $t .= $d; $j++;
        }
        $i = $j + 1; $any = 1; next;
      }
      if ($c eq '\\' && $i + 1 < $n) { $t .= substr($s, $i + 1, 1) unless substr($s, $i + 1, 1) eq "\n"; $i += 2; $any = 1; next }
      if ($c eq '$' && substr($s, $i + 1, 1) eq '(') { my ($raw, $nj) = $sub->($i); $t .= $raw; $i = $nj; $any = 1; next }
      if ($c eq "\x60") { my ($raw, $nj) = $bt->($i); $t .= $raw; $i = $nj; $any = 1; next }
      if ($c eq '(' && $any && $t !~ /=$/ && substr($s, $i + 1, 1) ne ')') {   # a glob group glued to the word, (a|b) or the qualifier (D): kept in the word
        my $e = index($s, ')', $i + 1);
        if ($e > $i && $e - $i < 200 && substr($s, $i + 1, $e - $i - 1) !~ /[\s;&<>()\x60\$]/) { $t .= substr($s, $i, $e - $i + 1); $i = $e + 1; $wgl = 1; next }
      }
      last if $c =~ /[ \t\n;&|()<>]/;
      $wgl = 1 if $c =~ /[*?\[{\$]/;
      $t .= $c; $i++; $any = 1;
    }
    return $any ? $t : undef;
  };
  while ($i < $n) {
    my $c = substr($s, $i, 1);
    if ($c eq "\n") { $flush->(); if (defined $hb_nl && $i == $hb_nl) { $i = $hb_next; undef $hb_nl; undef $hb_next; next } $i++; next }
    if ($c eq ' ' || $c eq "\t") { $i++; next }
    if ($c eq '\\' && substr($s, $i + 1, 1) eq "\n") { $i += 2; next }   # a backslash-newline: a blank
    if ($c eq '#') { my $j = index($s, "\n", $i); $i = $j < 0 ? $n : $j; next }
    if (substr($s, $i, 3) eq '<<<') { $i += 3; my $hs = $word->(); $cur->{hs} .= "$hs\n" if defined $hs; next }
    if (substr($s, $i, 2) eq '<<') {
      $i += 2; my $strip = 0; if (substr($s, $i, 1) eq '-') { $strip = 1; $i++ }
      $skipbl->(); my $d0 = $i; my $d = $word->() // ''; (my $dr = substr($s, $d0, $i - $d0)) =~ s/\\(.)/$1 eq "\n" ? '' : "\\$1"/gse; my $dq = $dr =~ /['"\\]/ ? 1 : 0;   # a quoted delimiter makes the body plain text (a backslash-newline in it quotes nothing: it joins the lines)
      my $nl = $hb_nl; unless (defined $nl) { $nl = $i - 1; while (($nl = index($s, "\n", $nl + 1)) >= 0) { my $k = $nl; $k-- while $k > $i && substr($s, $k - 1, 1) eq '\\'; last unless ($nl - $k) % 2 } }   # the end of the line that holds the <<, past a backslash-newline
      next if $nl < 0;
      my $p = defined $hb_next ? $hb_next : $nl + 1; my $body = ''; my ($acc, $acc0);
      while ($p < $n) {
        my $e = index($s, "\n", $p); $e = $n if $e < 0; my $l = substr($s, $p, $e - $p); $p = $e + 1; my $cmp = $l; $cmp =~ s/^\t+// if $strip; last if $cmp eq $d;
        unless ($dq) {   # an unquoted delimiter: sh joins a line that ends in a backslash to the next one before it compares the line with the delimiter, so EO<backslash-newline>F ends the body (tabs are stripped from the first line only)
          $acc0 = length $body unless defined $acc; $acc = defined $acc ? $acc . $l : $cmp;
          if ($acc =~ /(\\+)\z/ && length($1) % 2) { chop $acc } else { if ($acc eq $d) { substr($body, $acc0) = ''; last } undef $acc }
        }
        $body .= "$l\n";
      }
      $body =~ s/\\(.)/$1 eq "\n" ? '' : "\\$1"/gse unless $dq;   # and the body it hands on has no backslash-newline
      ($hb_nl, $hb_next) = ($nl, $p > $n ? $n : $p); $cur->{here} .= $body;
      unless ($dq) { my @b = cfg_body_subs($body); if (@b) { if (($CFG_FLAG{nsub} += @b) > 300) { cfg_cap('more than 300 command substitutions', 1) } else { push @{$cur->{subs}}, @b } } }
      next;
    }
    if ($c eq '>' || ($c eq '&' && substr($s, $i + 1, 1) eq '>')) {
      $i++ if $c eq '&'; $i++; $i++ if $i < $n && substr($s, $i, 1) eq '>';
      my $dup = 0; if ($i < $n && substr($s, $i, 1) eq '&') { if (substr($s, $i + 1, 1) =~ /[!|]/) { $i++ } else { $i++; $dup = 1 } }   # >& is a duplicate of a descriptor; >&! and >&| (zsh) write a file
      $i++ if $i < $n && substr($s, $i, 1) =~ /[|!]/;   # >| >! >>| >>! (zsh: write over an existing file)
      my $t = $word->(); $cur->{gl}{$t} = 1 if defined $t && $wgl; push @{$cur->{r}}, $t if defined $t && !($dup && $t =~ /^(?:\d+|-)$/); next;
    }
    if ($c eq '<') { $i++; my $rwr = ($i < $n && substr($s, $i, 1) eq '>') ? 1 : 0; $i++ if $i < $n && substr($s, $i, 1) =~ /[&>]/; my $t = $word->(); $cur->{gl}{$t} = 1 if defined $t && $wgl; push @{$cur->{$rwr ? 'rw' : 'in'}}, $t if defined $t; next }   # < file and <> file are kept for the known-readers pass
    if ($c eq '(' && substr($s, $i + 1, 1) eq '(') {   # ((arithmetic)): not a command; substitutions inside it still run
      my $e = cfg_paren_end($s, $i);
      if ($e < $n && substr($s, $e, 1) eq ')' && $e - 1 > $i + 1 && substr($s, $e - 1, 1) eq ')') { $take->($_) for cfg_body_subs(substr($s, $i + 2, $e - $i - 3)); $i = $e + 1; next }
    }
    if ($c =~ /[&|()]/ && @{$cur->{w}} && $cur->{w}[0] eq '[[' && !grep { $_ eq ']]' } @{$cur->{w}}) { my $op = ($c =~ /[&|]/ && substr($s, $i + 1, 1) eq $c) ? $c x 2 : $c; push @{$cur->{w}}, $op; push @{$cur->{wr}}, $op; $i += length $op; next }   # inside [[ ]]: && || ( ) are test operators, not command separators
    if ($c =~ /[;&|()]/) {
      my $outer = $cur; $outer->{pipe} = 1 if $c eq '|' && substr($s, $i + 1, 1) ne '|' && ($i == 0 || substr($s, $i - 1, 1) ne '|');   # a real pipe, not ||
      $flush->();
      if ($c eq '(') { my $pc = $i > 0 ? substr($s, $i - 1, 1) : ''; my $eqps = ($pc eq '=' && ($i < 2 || substr($s, $i - 2, 1) =~ /[ \t\n;&|(]/)) ? 1 : 0; push @stack, {outer => (($pc =~ /^[\$<>]$/ || $eqps) ? $outer : undef), ps => (($pc eq '<' || $eqps) ? 1 : 0), id => ++$gid} }   # <( ) =( ) hand the output to the command as a file, >( ) takes its input   # <( ) >( ) and zsh =( ) feed or take what the command prints
      elsif ($c eq ')') { pop @stack if @stack }
      $i++; next;
    }
    my $w0 = $i; my $wd = $word->(); if (!defined $wd) { $i++; next }
    next if $wd =~ /^\d+$/ && $i < $n && substr($s, $i, 1) =~ /[<>]/;
    $cur->{gl}{$wd} = 1 if $wgl;
    push @{$cur->{w}}, $wd; push @{$cur->{wr}}, substr($s, $w0, $i - $w0);   # wr: the word as written, quotes and all (pwsh run from the line reads it unquoted the way sh does: bash_word)
  }
  $flush->();
  return \@cmds;
}
sub cfg_installer {   # code-guard's own install.sh, uninstall.sh or merge-settings.py run against Claude Code settings or the code-guard folder
  my ($p, $cwd, $args) = @_; return () unless defined $p && length $p;
  my $bn = basename1($p); return () unless $bn =~ /^(?:install\.sh|uninstall\.sh|merge-settings\.py)$/;
  my @a = @{$args || []};
  my $r = real_path(cfg_expand($p), $cwd) // return (); (my $dir = $r) =~ s{/[^/]*$}{};
  return () unless -e "$dir/code-guard.pl" || -e "$dir/code-guard-main.pl";
  my $h = $ENV{HOME} // ''; my ($st, $dest, $dry) = ("$h/.claude/settings.json", "$h/.claude/code-guard", 0);
  # One walk with the script's own grammar: install.sh takes --settings, --dest and --root, uninstall.sh --settings and --dest, each with the next word as its value even when that word is --dry-run or another option.
  # --dry-run is the flag only where no option takes it. uninstall.sh and merge-settings.py (which reads --dry-run anywhere) then only print; install.sh still copies its files into --dest and runs the self-test there, so only --dest is judged.
  my %val = map { $_ => 1 } ($bn eq 'install.sh' ? qw(--settings --dest --root) : qw(--settings --dest));
  for (my $k = 0; $k < @a; $k++) {
    my $x = $a[$k];
    if ($bn ne 'merge-settings.py' && $val{$x}) { if (defined $a[$k + 1]) { if ($x eq '--settings') { $st = $a[$k + 1] } elsif ($x eq '--dest') { $dest = $a[$k + 1] } } $k++ }
    elsif ($x =~ /^--(settings|dest)=(.*)$/s) { if ($1 eq 'settings') { $st = $2 } else { $dest = $2 } }
    elsif ($x eq '--dry-run') { $dry = 1 }
  }
  if ($bn eq 'merge-settings.py') { my @pos = grep { !/^-/ } @a; $st = $pos[1] if @pos >= 2; undef $dest }
  return () if $dry && $bn ne 'install.sh';
  for my $t ($dry ? ($dest) : ($st, defined $dest ? ($dest) : ())) { my $tr = real_path(cfg_expand($t), $cwd) // next; my $why = protected_target($tr) or next; return (["the code-guard installer, which would change $why", $r, 'run']) }
  return ();
}
my $CFG_HFVARN = 'HOME|USERPROFILE|PATH|BASH_ENV|NODE_OPTIONS|PERL5OPT|PERL5LIB|PERLLIB|PERL5DB|XDG_CONFIG_HOME|CLAUDE_PROJECT_DIR|CLAUDE_CODE_SIMPLE|CLAUDE_CODE_SAFE_MODE|CLAUDE_CODE_SHELL_PREFIX|CLAUDE_CODE_GIT_BASH_PATH|DYLD_\w+|LD_\w+';   # variables that change which settings and hooks a claude start reads, or how its hooks run: HOME, and USERPROFILE on Windows, place ~/.claude; PATH, BASH_ENV (Git Bash runs the hooks on Windows) and the Perl ones change what a hook command runs; NODE_OPTIONS, DYLD_* and LD_* load code into claude; CLAUDE_CODE_SIMPLE is --bare, CLAUDE_CODE_SAFE_MODE is --safe-mode, CLAUDE_CODE_SHELL_PREFIX wraps every hook command, CLAUDE_CODE_GIT_BASH_PATH picks the bash that runs them on Windows
my $CFG_HFVARS = qr/^(?:$CFG_HFVARN)\z/;
my $CFG_HFNAME = qr/CLAUDE_CODE_(?:SIMPLE|SAFE_MODE|SHELL_PREFIX|GIT_BASH_PATH)(?![\w-])/i;   # Claude Code's own names among them (CLAUDE_CONFIG_DIR is looked for on its own)
sub cfg_set_re {   # a text that sets one of the variables a pattern names, not one that reads or compares it: an assignment (sh, cmd's set, a hashtable or an index), $env:, export, setx, setenv, SetEnvironmentVariable, the env: drive, the user's Environment key. $1 is the name as written
  my $nm = shift;
  return qr/(?|\$\{?env:($nm)\}?\s*\+?=(?!=)|(?<![\w\$-])(?<!\$\{)($nm)['"]?[\]\}]?\s*\+?=(?!=)|(?:SetEnvironmentVariable|putenv|setdefault|Environment\w*\.Add)\s*\(\s*['"]?($nm)|(?<![\w-])(?:setx(?:\.exe)?|setenv|export|Set-Item|New-Item|Set-Content|Add-Content|si|ni|sc|ac|set\s+-\w*x\w*)\s+(?:-(?:Path|LiteralPath)\s+)?['"]?(?:env:[\\\/]?)?($nm)|(?<![\w-])(?:New-ItemProperty|Set-ItemProperty|sp|New-Item|ni)\b[^;|\n]*?-Name\s+['"]?($nm)|(?<![\w-])reg(?:\.exe)?\s+add\b[^;|\n]*?[\\\/-]v\s+['"]?($nm))/i;
}
my $CFG_HFSET = cfg_set_re($CFG_HFNAME);   # one of Claude Code's own being set
my $CFG_HFSETALL = cfg_set_re(qr/(?:$CFG_HFVARN)(?![\w-])/i);   # any of them being set (Windows reads names in any letter case)
my $CFG_HFENVKEY = qr/["']((?:$CFG_HFVARN)|CLAUDE_CONFIG_DIR)["']\s*:/i;   # one of them as a key of a settings text: its env block sets the variable for the session and every hook it runs
my $CFG_HFKEY = qr/(disableAllHooks|allowManagedHooksOnly)["']?(?:\s|\/\*.*?\*\/|\/\/[^\n]*)*:(?:\s|\/\*.*?\*\/|\/\/[^\n]*)*true/s;   # a settings key that turns the hooks off, set to true; comments between the words count, in case a reader takes them
sub cfg_unescape_views {   # the text as written, then as each round of escape decoding gives it (at most three rounds): JSON's \uXXXX, \/ and \", printf's and echo -e's \xHH and \NNN, PowerShell's backtick escapes, so that a key spelled with escapes reads as the key (G18-1). A view, for matching only
  my $t = shift // ''; my @v = ($t); no warnings;
  my %e = (b => "\b", f => "\f", n => "\n", r => "\r", t => "\t", a => "\a", e => "\e", v => "\x0b", 0 => "\0");
  for (1 .. 3) {
    my $s = $v[-1]; last unless $s =~ /[\\\x60]/;
    $s =~ s{\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{1,2})|([0-7]{1,3})|(.))|\x60(?:u\{([0-9a-fA-F]{1,6})\}|(.))}{defined $1 ? chr(hex $1) : defined $2 ? (hex($2) <= 0x10FFFF ? chr(hex $2) : '') : defined $3 ? chr(hex $3) : defined $4 ? chr(oct $4) : defined $5 ? ($e{$5} // $5) : defined $6 ? (hex($6) <= 0x10FFFF ? chr(hex $6) : '') : ($e{$7} // $7)}gse;
    last if $s eq $v[-1]; push @v, $s;
  }
  return @v;
}
sub cfg_hookfree {   # how a claude command would start without these hooks, or undef. $lv: the variables the line assigns anywhere (an export or an assignment earlier on the line reaches claude as a prefix does: G18-3)
  my ($a, $env, $cfgdir, $cmd, $cwd, $lv) = @_;
  return 'with CLAUDE_CONFIG_DIR set' if exists $env->{CLAUDE_CONFIG_DIR} || $cfgdir;
  for my $v (sort keys %$env) { return "with $v changed" if $v =~ $CFG_HFVARS }
  for my $v (sort keys %{$lv || {}}) { return "with $v changed on the line" if $v =~ $CFG_HFVARS }
  for (my $k = 0; $k < @$a; $k++) {
    my $x = $a->[$k];
    return $1 if $x =~ /^(--bare|--safe-mode)(?:=.*)?\z/s;   # --safe-mode loads no hooks but managed ones
    if ($x =~ /^--setting-sources(?:=(.*))?$/s) { my $v = defined $1 ? $1 : ($a->[$k + 1] // ''); return "--setting-sources $v" unless $v =~ /\buser\b/ }
    if ($x =~ /^--settings(?:=(.*))?$/s) {
      my $v = defined $1 ? $1 : ($a->[$k + 1] // ''); my $txt = $v;
      if ($v !~ /^\s*\{/) {
        my $f = real_path(cfg_expand($v), $cwd); my $fh;
        if (defined $f && -e $f) { return '--settings with a file the guard cannot read' unless -f _ && (-s _ || 0) < 1_048_576 && open($fh, '<', $f); local $/; $txt = <$fh> // ''; close $fh }   # not a plain file (a pipe, /dev/stdin, a folder), 1 MB or more, or unreadable: fail closed
        else { $txt = $cmd }   # a file the same command writes: judge by the command text
      }
      for my $s (cfg_unescape_views($txt)) { return "--settings with $1" if $s =~ $CFG_HFKEY }   # the key in any spelling JSON allows (\u escapes), in the text or the file
      for my $s (cfg_unescape_views($txt)) { return "--settings with $1 in its env" if $s =~ $CFG_HFENVKEY }   # an env block that sets HOME, PATH, CLAUDE_CODE_SHELL_PREFIX and the like: Claude Code writes it into its environment, which every hook inherits
    }
  }
  return undef;
}
my %CFG_KEYWORD = map { $_ => 1 } qw(if then else elif fi while until do done in esac { } ! time coproc ]]);
sub cfg_hits {   # [why, what, verb] for each write to a protected path, run of the installer, or Claude Code start without these hooks
  my ($cmd, $cwd, $depth, $unk0) = @_; $depth //= 0; return () if $depth > 4 || !defined $cmd || !length $cmd;
  my $cmds = cfg_lex($cmd); my (@hits, %vars, %seen);
  for my $c (@$cmds) {   # values the command assigns anywhere, for $NAME in later words
    my @w = @{$c->{w}}; shift @w while @w && ($w[0] =~ /^(?:export|local|declare|readonly|typeset)$/ || $CFG_KEYWORD{$w[0]}); shift @w while @w && $w[0] =~ /^-/;
    if (@w >= 3 && $w[0] eq 'for' && $w[2] eq 'in') { for my $v (@w[3 .. $#w]) { push @{$vars{$w[1]}}, $v unless $seen{"$w[1]\0$v"}++ } next }
    for my $x (@w) { last unless $x =~ /^([A-Za-z_]\w*)=(.*)$/s; my ($n, $v) = ($1, $2); $v =~ s/\$\{?\Q$n\E\b\}?//g; push @{$vars{$n}}, $v unless $seen{"$n\0$v"}++ }
  }
  my ($cw, %scw, @dstk) = ($cwd);   # follows cd, pushd and popd; a ( ) group or a substitution has a folder of its own
  my $cur = $cwd;   # the folder the command being looked at runs in
  my ($cwunk, %sunk, $curunk) = ($unk0 ? 1 : 0);   # 1 while that folder can't be told (a cd to a value the line can't resolve): git is not asked about a guessed folder
  my $chk = sub {
    my ($p, $inside) = @_; return unless defined $p && length $p && $p !~ /^-/;
    for my $q (cfg_subst($p, \%vars, $cur)) {
      my $qe = cfg_expand($q); my $r = real_path($qe, $cur, ($CFG_NOFINAL && $qe !~ m{/$}) ? 1 : 0) // next; my $why = $inside ? cfg_inside($r) : protected_target($r);
      $why //= gi_hit($r, $inside);   # a file code-guard reads in the projects folder (for a remover, also a folder that holds one)
      if ($why) { push @hits, [$why, $r, 'change']; return }
    }
  };
  my $cfgdir = $cmd =~ /\bCLAUDE_CONFIG_DIR=/ ? 1 : 0;
  for my $c (@$cmds) {
    { my $sk = ($c->{outer} ? "$c->{outer}" : '') . '|' . ($c->{grp} // 0); $cur = $sk ne '|0' ? ($scw{$sk} //= $cw) : $cw; $curunk = $sk ne '|0' ? ($sunk{$sk} //= $cwunk) : $cwunk; }
    $chk->($_) for @{$c->{r}};
    $CFG_GDIRTY = 1 if grep { defined && m{(?:^|/)\.git(?:/|\z)}i } @{$c->{r}};   # a write into a .git folder can move refs or the index
    my @w = @{$c->{w}}; my (%env, $xa, @cdir, $split);
    for (1 .. 4) {   # keywords, NAME=value prefixes and wrapper programs (and xargs) in front of the command
      my ($w2, $en2, $ev2, $wr2, $sp2, $cd2) = cfg_unwrap(@w); @w = @$w2; $env{$en2->[$_]} = $ev2->[$_] for 0 .. $#$en2; $xa = 1 if ($wr2 // '') =~ /(?:^|\s)xargs(?:\s|\z)/;   # cfg_unwrap peels xargs off itself
      push @cdir, @{$cd2 || []}; $split ||= $sp2;
      last if $split || !(@w && basename1($w[0]) eq 'xargs');
      shift @w; $xa = 1; while (@w && $w[0] =~ /^-/) { my $o = shift @w; shift @w if $o =~ /^-[IEdLnPsaJ]$/ && @w }
    }
    next unless @w;
    for my $d (@cdir) { my @v = uniq(map { cfg_expand($_) } cfg_subst($d, \%vars, $cur)); my $r = (@v == 1 && $v[0] !~ /[\$\x60]/) ? real_path($v[0], $cur) : undef; if (defined $r) { $cur = $r } else { $curunk = 1 } }   # env -C or --chdir: the program runs in that folder, and one the line can't resolve can't be told (G12-2)
    if ($split) { push @hits, cfg_hits(join(' ', $w[0], map { shq($_) } @w[1 .. $#w]), $cur, $depth + 1, $curunk); next }   # env -S: its string is the command it runs (G12-2)
    if ($w[0] =~ /^\$/) { my @sv = cfg_subst($w[0], \%vars, $cur); my ($bad) = grep { my $bb = basename1($_); $CFG_DESTRUCT{$bb} || $CFG_COPY{$bb} || $bb =~ /^(?:tee|sponge|dd|curl|wget|sed|gsed|bash|sh|zsh|eval|claude)$/ } @sv; $w[0] = defined $bad ? $bad : $sv[0] }
    my $b = basename1($w[0]); my @a = @w[1 .. $#w];
    my ($gn, $gs) = cfg_git_name($b); unshift @a, $gs if defined $gs;   # git or gh in any spelling, and git-NAME as git NAME (G12-1)
    cfg_git_mark($b, \@a) unless defined $gn;
    if ($b eq 'cd' || $b eq 'pushd' || $b eq 'popd') { my $u0 = $CFG_UNKCWD; $CFG_UNKCWD = 0; my $r = cfg_cd($b, \@a, $cur, \%vars, \@dstk); my $gu = (!defined $r || $CFG_UNKCWD || cfg_cd_vague(\@a, $cur, \%vars)) ? 1 : 0; $CFG_UNKCWD ||= $u0; my $sk = ($c->{outer} ? "$c->{outer}" : '') . '|' . ($c->{grp} // 0); if ($sk ne '|0') { $sunk{$sk} = $gu } else { $cwunk = $gu } if (defined $r) { $vars{OLDPWD} = [$cur]; $vars{PWD} = [$r]; if ($sk ne '|0') { $scw{$sk} = $r } else { $cw = $r } } next }   # $gu: the folder after it is a guess, which git is not asked about
    if ($b =~ /^(?:bash|sh|zsh|dash|ksh)$/) {
      my $inline = 0;
      for my $k (0 .. $#a) { if ($a[$k] =~ /^-[a-zA-Z]*c[a-zA-Z]*$/ && defined $a[$k + 1]) { push @hits, cfg_hits($a[$k + 1], $cur, $depth + 1, $curunk); $inline = 1; last } }
      push @hits, cfg_hits($c->{here}, $cur, $depth + 1, $curunk) if length $c->{here};
      if (!$inline) {
        my ($si) = grep { $a[$_] !~ /^-/ } 0 .. $#a; push @hits, cfg_installer($a[$si], $cur, [@a[$si + 1 .. $#a]]) if defined $si;
        if (!defined $si || grep { $_ eq '-s' } @a) { for my $x (map { (@{$_->{w}}, @{$_->{in} || []}) } @$cmds) { push @hits, cfg_installer($x, $cur, \@a) } }   # the installer fed to the shell through its standard input
      }
      next;
    }
    if (($b eq 'source' || $b eq '.') && @a) { push @hits, cfg_installer($a[0], $cur, [@a[1 .. $#a]]); next }
    if ($b eq 'eval') { push @hits, cfg_hits(join(' ', @a), $cur, $depth + 1, $curunk); next }
    if ($b eq 'claude' || $b eq 'claude-code' || $w[0] =~ m{/claude/versions/[^/]+$} || ($b =~ /^(?:npx|bunx|pnpx)$/ && grep { /claude-code/ } @a)) {
      { my @op = grep { !/^-/ } @a; if (@op >= 2 && (($op[0] =~ /^plugins?$/ && $op[1] =~ /^(?:enable|disable|install|uninstall|remove|update|marketplace)$/) || ($op[0] eq 'config' && $op[1] =~ /^(?:set|add|remove|delete)$/))) { push @hits, ['Claude Code settings (this command edits them)', "claude $op[0] $op[1]", 'change'] } }
      my $hf = cfg_hookfree(\@a, \%env, $cfgdir, $cmd, $cur, \%vars); push @hits, ['a Claude Code session without these hooks', "claude $hf", 'start'] if $hf; next;
    }
    if ($b ne 'claude' && $b !~ /^(?:echo|printf|grep|egrep|fgrep|rg|cat|git|gh|sed|awk|head|tail|less|more|jq|wc|ls|find|which|man|type|test|tr|cut|sort|uniq|diff|tee|sponge)$/) { my $hft = cfg_hookfree_text(join(' ', @a, cfg_code_args($b, \@a))); push @hits, ['a Claude Code session without these hooks', "claude $hft", 'start'] if $hft }   # claude started by another program, in a terminal multiplexer or from inline code
    { my ($pn) = (($b eq 'launchctl' && ($a[0] // '') eq 'setenv') || $b =~ /^setx(?:\.exe)?\z/i) ? (grep { /^(?:CLAUDE_CONFIG_DIR\z|$CFG_HFNAME)/ } @a) : ();   # launchctl setenv, and Windows' setx: every later session gets it (launchctl getenv only reads)
      push @hits, ['a Claude Code session without these hooks', "$pn set for later sessions", 'start'] if defined $pn }
    push @hits, cfg_installer($w[0], $cur, \@a);
    if (lc($b) eq 'find') {   # find -exec, -execdir, -ok and -okdir run a command, read here as one (G12-2): {} and a word the line can't resolve are unknown words, and -execdir runs in each found file's folder, which can't be told
      my @x = @a;
      while (@x) {
        my $y = shift @x; next unless $y =~ /\A-(?:exec|execdir|ok|okdir)\z/;
        my @s; push @s, shift @x while @x && $x[0] ne ';' && $x[0] ne '+'; shift @x; next unless @s;
        push @hits, cfg_hits(join(' ', map { (index($_, '{}') >= 0 || /[\$\x60]/) ? '"$CODE_GUARD_UNKNOWN"' : shq($_) } @s), $cur, $depth + 1, ($curunk || $y =~ /dir\z/) ? 1 : 0);
      }
    }
    if (!defined $gn && !@hits) {   # git started from inline code (python -c, node -e, awk's system and the like): its words are unknown, so what it changes can't be told beforehand (G12-2)
      (my $ib2 = $b) =~ s/^(python)[\d.]*$/$1/;
      for my $gw (cfg_git_in_code(join("\n", cfg_code_args($b, \@a), $CFG_CODEFLAG{$ib2} ? ($c->{here} // '') : ()))) { push @hits, cfg_git_tree([@$gw, '"$CODE_GUARD_UNKNOWN"'], $cur, $curunk, \%env, \%vars, $depth, $c, 0, 0); last if @hits }
    }
    if (defined $gn) { push @hits, cfg_git_tree(\@a, $cur, $curunk, \%env, \%vars, $depth, $c, $gn eq 'gh', $xa) unless @hits; next }   # git that rewrites the working tree: the protected files it would change
    if ($b eq 'tee' || $b eq 'sponge') { $chk->($_) for grep { !/^-/ } @a; next }
    if ($CFG_DESTRUCT{$b}) { local $CFG_NOFINAL = ($b eq 'rm' || $b eq 'unlink') ? 1 : 0; my $end = 0; for (@a) { if (!$end && $_ eq '--') { $end = 1; next } $chk->(/^-/ ? "./$_" : $_, 1) if $end || !/^-/ } next }   # after --, a name that starts with a dash is a name (the folders in ~/.claude/projects do)
    if ($CFG_COPY{$b}) {
      my (@p, $tdir, $end); for (my $k = 0; $k < @a; $k++) { my $x = $a[$k]; if ($end) { push @p, ($x =~ /^-/ ? "./$x" : $x); next } if ($x eq '--') { $end = 1; next } if ($x eq '-t' || $x eq '--target-directory') { $tdir = $a[++$k]; next } if ($x =~ /^--target-directory=(.*)$/s) { $tdir = $1; next } next if $x =~ /^-/; push @p, $x }   # after --, a name that starts with a dash is a name
      my @dest = defined $tdir ? ($tdir) : @p >= 2 ? ($p[-1]) : ($b eq 'ln' && @p == 1) ? ('.') : ();
      my @src = defined $tdir ? @p : @p >= 2 ? @p[0 .. $#p - 1] : @p;
      my $rec = grep { /^-[a-zA-Z]*[rRa]/ || /^--(?:recursive|archive)$/ } @a;   # a folder copied whole can carry a settings file with it
      for my $d (@dest) { $chk->($d); for my $sp (@src) { my $bn = basename1($sp); $chk->("$d/$bn", $rec) if length $bn } }
      if (($rec || $b eq 'mv' || $b eq 'ditto') && !@hits) {   # a folder copied or moved whole: the files in it that would land on a file code-guard reads
        for my $d (@dest) { my $rd = real_path(cfg_expand($d), $cur) // next; for my $sp (@src) { my $rs = real_path(cfg_expand($sp), $cur) // next; my $why = gi_copy_in($rs, $rd); if ($why) { push @hits, [$why, "$rs -> $rd", 'change']; last } } last if @hits }
      }
      if ($b eq 'mv') { $chk->($_, 1) for @src }
      next;
    }
    if ($b eq 'dd') { for (@a) { $chk->($1) if /^of=(.*)$/s } next }
    if ($b eq 'curl') { for (my $k = 0; $k < @a; $k++) { if ($a[$k] =~ /^-[a-zA-Z]*o$|^--output$/) { $chk->($a[$k + 1]) } elsif ($a[$k] =~ /^--output=(.*)$/s) { $chk->($1) } } next }
    if ($b eq 'wget') { for (my $k = 0; $k < @a; $k++) { if ($a[$k] eq '-O') { $chk->($a[$k + 1]) } elsif ($a[$k] =~ /^--output-document=(.*)$/s || $a[$k] =~ /^-O(.+)$/s) { $chk->($1) } } next }
    if ($b =~ /^g?sed$/) { if (grep { /^-[a-zA-Z]*i|^--in-place/ } @a) { $chk->($_) for grep { !/^-/ } @a } next }
    (my $ib = $b) =~ s/^(python)[\d.]*$/$1/;
    if (my $cf = $CFG_CODEFLAG{$ib}) {
      $chk->($_) for ($ib =~ /^(?:perl|ruby)$/ && grep { /^-(?![MmIdDCxV])[a-zA-Z0-9]*i/ } @a) ? (grep { !/^-/ } @a) : ();   # -i, -pi, -i.bak; not -Mstrict or -Ilib
      my @ci = grep { $a[$_] =~ $cf } 0 .. $#a;
      my $code = join("\n", (map { $a[$_ + 1] // '' } @ci), $c->{here});
      if (length $code && $code =~ $CFG_WRITE_CODE) { $chk->($_) for $code =~ /$CFG_PATH_IN_CODE/g }
      if (!@ci) { my ($si) = grep { $a[$_] !~ /^-/ } 0 .. $#a; push @hits, cfg_installer($a[$si], $cur, [@a[$si + 1 .. $#a]]) if defined $si }
      next;
    }
  }
  if (!grep { $_->[2] eq 'start' } @hits) {   # one of Claude Code's variables set in a line that writes a file (a shell's startup file, by a redirect, tee or a here-document) or runs a program that keeps it for later sessions (setx, SetEnvironmentVariable, the registry, launchctl setenv), also inside a wrapper's or inline code's text
    my $pv = $cmd =~ /(CLAUDE_CONFIG_DIR)\s*=/ ? $1 : $cmd =~ $CFG_HFSET ? $1 : undef;
    push @hits, ['a Claude Code session without these hooks', "$pv set for later sessions", 'start'] if defined $pv && ((grep { @{$_->{r} || []} || grep { /^(?:tee|sponge)(?:\.exe)?\z/i } map { basename1($_) } @{$_->{w} || []} } @$cmds) || $cmd =~ /(?<![\w-])(?:setx|SetEnvironmentVariable|launchctl\s+setenv|reg(?:\.exe)?\s+add|Set-ItemProperty|New-ItemProperty)(?![\w-])/i);
  }
  return @hits;
}
# ---------- known readers: a command that names a protected path passes only if it can't change it ----------
# Rule: every simple command in the line that names a settings file, the code-guard folder or a managed settings location (in a word, a redirect,
# a here-document or here-string, inline code, or a command substitution) must be a known reader, a builtin that only prints or sets shell state,
# or a cp that only copies the file out. Anything else (interpreters, wrappers, ln, chmod, rsync, unknown tools) counts as a change.
my %CFG_READER = map { $_ => 1 } qw(cat tac head tail less more grep egrep fgrep rg jq wc shasum sha1sum sha224sum sha256sum sha384sum sha512sum md5 md5sum cksum
  stat ls file diff cmp test [ [[ readlink realpath basename dirname du nl od hexdump strings cut tr column fold rev sort uniq xxd find date
  tree df plutil which whereis sed gsed awk gawk mawk nawk comm);
my %CFG_GIT_RO = map { $_ => 1 } qw(ls-files status log show diff rev-parse rev-list ls-tree cat-file show-ref for-each-ref describe shortlog blame grep check-ignore merge-base name-rev diff-tree diff-files diff-index count-objects add);
sub cfg_git_ok {   # git with a read-only subcommand and no option that runs a program or writes a file; the repository's own configuration (core.fsmonitor, diff.external, aliases) is not read
  my @a = @{$_[0]};
  while (@a) {
    my $x = $a[0];
    if ($x eq '-C' || $x eq '--git-dir' || $x eq '--work-tree') { return 0 unless @a >= 2; splice @a, 0, 2; next }
    if ($x eq '-c') { return 0 unless @a >= 2 && $a[1] =~ /^(?:color\.[\w.-]+|core\.(?:quotepath|abbrev|precomposeunicode|pager=cat)|log\.[\w-]+|diff\.(?:renames|algorithm|context)|safe\.directory|pager\.[\w-]+)(?:=|$)/i && $a[1] !~ /^core\.pager=(?!cat$)/i; splice @a, 0, 2; next }
    if ($x =~ /^-C./ || $x =~ /^--(?:git-dir|work-tree)=/ || $x =~ /^(?:--no-optional-locks|--no-pager|-P|--no-replace-objects|--literal-pathspecs|--glob-pathspecs|--noglob-pathspecs|--icase-pathspecs)$/) { shift @a; next }
    last;
  }
  return 0 unless @a; my $sub = shift @a;
  return 0 unless $CFG_GIT_RO{$sub};
  return 0 if grep { /^(?:--output(?:=|$)|--ext-diff$|--textconv$|-O|--open-files-in-pager|--paginate$|--exec-path|--config-env)/ } @a;
  return 1;
}
# ---------- git commands that rewrite the working tree ----------
# checkout, switch, restore, reset --hard, stash, merge, rebase, cherry-pick, revert, am, apply, clean, read-tree -u, worktree add and rm can replace,
# delete or create a settings file in a repository without naming it. Before such a command runs, code-guard asks git which files it would change: what
# differs between HEAD and the commit a checkout, merge or reset goes to; what a stash, patch, cherry-pick or revert carries; what a clean or an rm
# removes. Each protected file among them is judged as a write to it. A command whose effect can't be read beforehand (pull, bisect, submodule,
# sparse-checkout, rebase -i, gh pr checkout, an alias or git-<name> program it does not know, a value the line can't resolve, a rewrite after another
# git command on the line that moves refs or the index) counts as changing every protected file the repository tracks. Its own git asks with no optional
# locks, no network and no fsmonitor, at most 3 s a question and 8 s a command line; when git can't answer, a repository that could hold a protected file
# is judged as changed. A replay asks nothing: today's repositories are not the ones the replayed commands met.
my %CFG_GIT_PURE = map { $_ => 1 } qw(status log show diff rev-parse rev-list ls-files ls-tree cat-file show-ref for-each-ref describe shortlog blame
  annotate grep check-ignore check-attr check-mailmap check-ref-format merge-base name-rev diff-tree diff-files diff-index count-objects whatchanged help
  version var cherry range-diff show-branch verify-commit verify-tag verify-pack fsck ls-remote format-patch archive bugreport get-tar-commit-id column
  difftool);   # move no ref, no index entry and no file
my %CFG_GIT_KEEP = map { $_ => 1 } (keys %CFG_GIT_PURE, qw(add stage commit fetch push remote branch tag config notes reflog replace update-ref
  symbolic-ref update-index write-tree commit-tree mktree mktag hash-object init clone mv send-email request-pull credential daemon rerere bundle
  unpack-objects fast-export fast-import index-pack pack-objects merge-file merge-tree mailinfo mailsplit interpret-trailers patch-id stripspace
  upload-pack receive-pack upload-archive shell show-index gc repack prune prune-packed pack-refs maintenance commit-graph multi-pack-index));   # rewrite no file of the working tree (add and mv change the index, commit moves HEAD: they still mark the line)
my %CFG_GIT_ALL = map { $_ => 1 } qw(pull bisect sparse-checkout submodule filter-branch mergetool checkout-index citool gui instaweb);   # rewrite it in ways not read beforehand
my %CFG_GIT_OPTS = (   # per subcommand: the short options that take a value, the long options that do, the long flags
  checkout => ['bB', [qw(orphan conflict pathspec-from-file)], [qw(force merge patch detach ours theirs quiet progress overlay guess track ignore-skip-worktree-bits ignore-other-worktrees overwrite-ignore recurse-submodules pathspec-file-nul)]],
  switch => ['cC', [qw(create force-create orphan conflict)], [qw(detach force discard-changes merge guess track quiet progress recurse-submodules ignore-other-worktrees)]],
  restore => ['s', [qw(source conflict pathspec-from-file)], [qw(staged worktree ours theirs merge patch overlay ignore-unmerged ignore-skip-worktree-bits quiet progress recurse-submodules pathspec-file-nul)]],
  reset => ['', [qw(pathspec-from-file)], [qw(hard soft mixed merge keep quiet intent-to-add patch recurse-submodules refresh pathspec-file-nul)]],
  stash => ['m', [qw(message pathspec-from-file)], [qw(include-untracked all keep-index staged patch quiet index pathspec-file-nul)]],
  merge => ['mFsX', [qw(message file strategy strategy-option into-name cleanup)], [qw(abort continue quit commit squash ff ff-only edit stat verify autostash allow-unrelated-histories rerere-autoupdate signoff quiet verbose progress log)]],
  rebase => ['xsXC', [qw(onto exec strategy strategy-option empty whitespace)], [qw(abort continue skip quit edit-todo show-current-patch root interactive autosquash autostash keep-base merge apply fork-point force-rebase quiet verbose stat update-refs reapply-cherry-picks ignore-whitespace ignore-date committer-date-is-author-date rerere-autoupdate signoff rebase-merges)]],
  'cherry-pick' => ['mX', [qw(mainline strategy strategy-option cleanup)], [qw(abort continue skip quit commit edit ff allow-empty allow-empty-message keep-redundant-commits signoff rerere-autoupdate)]],
  am => ['pC', [qw(directory exclude include whitespace resolvemsg patch-format quoted-cr empty)], [qw(abort continue skip quit resolved show-current-patch threeway keep signoff quiet reject)]],
  apply => ['pC', [qw(directory exclude include whitespace build-fake-ancestor)], [qw(check stat numstat summary apply cached index intent-to-add threeway reverse reject unidiff-zero allow-empty inaccurate-eof recount verbose quiet unsafe-paths add ignore-space-change ignore-whitespace)]],
  clean => ['e', [qw(exclude)], [qw(force interactive dry-run quiet)]],
  'read-tree' => ['', [qw(prefix exclude-per-directory index-output)], [qw(reset dry-run trivial aggressive empty sparse-checkout recurse-submodules quiet)]],
  worktree => ['bB', [qw(reason)], [qw(force detach checkout lock orphan guess-remote track quiet relative-paths)]],
  rm => ['', [qw(pathspec-from-file)], [qw(cached force dry-run ignore-unmatch sparse quiet pathspec-file-nul)]],
);
$CFG_GIT_OPTS{revert} = $CFG_GIT_OPTS{'cherry-pick'};
my %CFG_GIT_LOOK = map { $_ => 1 } qw(cat tac head tail less more grep egrep fgrep rg jq wc shasum sha1sum sha256sum sha512sum md5 md5sum cksum stat ls file diff cmp
  test [ [[ readlink realpath basename dirname du nl od hexdump strings xxd tree echo printf pwd true false cd pushd popd);   # programs that only read what they name
sub cfg_git_name {   # ('git') or ('gh') when a program name runs git or gh (G12-1): in any letter case, since a disk that ignores case (Windows, a Mac's default) runs GIT as git, with or without .exe; and ('git', NAME) for git-NAME, which runs as git NAME (a dashed builtin in git's exec path, or a git-NAME program)
  my $l = lc(shift // ''); $l =~ s/\.exe\z//;
  return ($l) if $l eq 'git' || $l eq 'gh';
  return ('git', $1) if $l =~ /\Agit-([a-z0-9][a-z0-9-]*)\z/;
  return ();
}
my $CFG_SPAWN_CODE = qr/\b(?:system|exec[lvpe]*|spawn\w*|popen\w*|Popen|check_output|check_call|run|call|getoutput|getstatusoutput|execSync|execFile\w*|execa\w*|shell_exec|passthru|proc_open)\s*[\(\[{"']|\b(?:subprocess|child_process|Open3|ProcessBuilder|getRuntime|Command|spawn|popen|qx|system)\b|%x\s*[\[{(|]|\x60|\|\s*getline|\|&/;   # inline code that can start a program (G12-2)
my %CFG_GH_CMD = map { $_ => 1 } qw(agent-task alias api attestation auth browse cache codespace cs completion config copilot extension extensions ext gist gpg-key help issue label org pr preview project release repo ruleset rs run search secret ssh-key status variable workflow accessibility a11y version);   # gh's own commands: another first word is an alias (gh co) or an extension (G12-5)
my %CFG_GIT_DASHED = map { $_ => 1 } qw(checkout switch restore reset stash merge rebase pull cherry-pick revert am apply clean read-tree worktree rm mv sparse-checkout submodule bisect checkout-index);   # git-NAME in code: the builtins that rewrite the working tree (git-core and the like are folder names)
sub cfg_git_in_code {   # [the options before the subcommand, the subcommand] for each git command inline code may start (G12-2): the word git in any spelling followed by a subcommand, as a quoted list (['git', 'checkout']) or a command string, in code that can start a program
  my $code = shift // ''; return () unless $code =~ /git/i && $code =~ $CFG_SPAWN_CODE;
  my @t = $code =~ m{([\w./\\:\@~^{}-]+)}g; my @r;
  for my $i (0 .. $#t) {
    (my $p = $t[$i]) =~ tr{\\}{/}; my ($gn, $gs) = cfg_git_name(basename1($p)); next unless defined $gn && $gn eq 'git' && (!defined $gs || $CFG_GIT_DASHED{$gs});
    my ($j, @pre) = ($i + 1);
    while (!defined $gs && $j <= $#t && $t[$j] =~ /\A-/) { my $o = $t[$j++]; push @pre, $o; push @pre, $t[$j++] if $o =~ /\A-[Cc]\z/ && $j <= $#t }
    my $sub = $gs // $t[$j] // next; next unless $sub =~ /\A[a-z][a-z0-9-]*\z/;
    push @r, [@pre, $sub]; last if @r >= 8;
  }
  return @r;
}
sub cfg_git_mark {   # a program other than git that names a path in a .git folder, and is not one that only reads, can move refs or the index: a tree rewrite after it on the line is not read beforehand
  my ($b, $a) = @_; return if $CFG_GIT_LOOK{$b};
  $CFG_GDIRTY = 1 if grep { m{(?:^|/)\.git(?:/|\z)}i } @$a;
}
sub cfg_cd_vague {   # 1 when a cd, pushd or popd word holds a span the line can't resolve (a variable, a substitution, a glob): cfg_cd then gives a protected folder the span could denote, the right guess for a writer's words but not a folder git can be asked about
  my ($a, $cw, $vars) = @_; my @args = @{$a || []}; shift @args while @args && $args[0] =~ /^-[LPe@]+$/;
  for my $d (@args) { for my $v (cfg_subst(cfg_cwdsyn($d, $cw, $vars), $vars, $cw)) { return 1 if cfg_expand($v) =~ /[\$\x60*?\[{(]/ } }
  return 0;
}
sub cfg_git_split {   # (subcommand, [its words], {C => [-C folders], c => [-c settings], ps => [pathspec options], git-dir, work-tree, odd => an option it does not follow}) of the words after git; no subcommand for an option that only prints
  my @a = @{$_[0]}; my %g = (C => [], c => [], ps => []);
  while (@a) {
    my $x = $a[0];
    if ($x eq '-C' || $x eq '-c') { shift @a; push @{$g{$x eq '-C' ? 'C' : 'c'}}, shift(@a) // ''; next }
    if ($x =~ /^--(git-dir|work-tree)=(.*)\z/s) { shift @a; $g{$1} = $2; next }
    if ($x =~ /^--(git-dir|work-tree)\z/) { shift @a; $g{$1} = shift(@a) // ''; next }
    if ($x =~ /^--(?:literal|glob|noglob|icase)-pathspecs\z/) { push @{$g{ps}}, shift @a; next }
    if ($x =~ /^(?:-p|--paginate|-P|--no-pager|--no-replace-objects|--no-optional-locks|--no-lazy-fetch|--no-advice)\z/) { shift @a; next }
    return (undef, [], \%g) if $x =~ /^(?:--version|--help|-h|-v|--html-path|--man-path|--info-path|--exec-path)\z/;
    last if $x !~ /^-/;
    shift @a; $g{odd} = 1; shift @a if $x =~ /^--(?:namespace|config-env|attr-source|super-prefix)\z/;   # --bare, --namespace, --exec-path=, --config-env and the like
  }
  my $sub = shift @a; return ($sub, \@a, \%g);
}
sub cfg_git_pure {   # a git subcommand that moves no ref and no index entry, so a tree rewrite after it on the line still meets what git is asked about now
  my ($sub, $a) = @_; return 1 if $CFG_GIT_PURE{$sub};
  my @p = grep { !/^-/ } @$a; my $o = join(' ', grep { /^-/ } @$a);
  return 1 if $sub eq 'branch' && $o !~ /(?:^|\s)(?:-[a-zA-Z]*[dDmMcCfu]|--(?:delete|move|copy|force|set-upstream|unset-upstream|edit-description|track|no-track|create-reflog|recurse-submodules))/ && (!@p || $o =~ /(?:^|\s)(?:-[a-zA-Z]*[lar]|--(?:list|all|remotes|contains|no-contains|merged|no-merged|points-at))/);
  return 1 if $sub eq 'tag' && $o !~ /(?:^|\s)(?:-[a-zA-Z]*[dfasmFu]|--(?:delete|force|annotate|sign|message|file|local-user|create-reflog|edit|cleanup|trailer))/ && (!@p || $o =~ /(?:^|\s)(?:-[a-zA-Z]*l|--(?:list|contains|no-contains|merged|no-merged|points-at))/);
  return 1 if $sub eq 'stash' && @p && $p[0] =~ /^(?:list|show)\z/;
  return 1 if $sub eq 'remote' && (!@p || $p[0] =~ /^(?:show|get-url)\z/);
  return 1 if $sub eq 'config' && ($o =~ /(?:^|\s)(?:--(?:get|get-all|get-regexp|get-urlmatch|list|get-color|get-colorbool)|-l)(?:\s|=|\z)/ || (@p && $p[0] =~ /^(?:get|list)\z/) || (@p == 1 && $o !~ /--(?:unset|add|replace-all|rename-section|remove-section|edit)|(?:^|\s)-e(?:\s|\z)/));
  return 1 if ($sub eq 'worktree' || $sub eq 'sparse-checkout') && @p && $p[0] eq 'list';
  return 1 if ($sub eq 'notes' || $sub eq 'reflog' || $sub eq 'submodule') && (!@p || $p[0] =~ /^(?:list|show|get-ref|exists|status|summary)\z/);
  return 1 if $sub eq 'symbolic-ref' && @p == 1 && $o !~ /(?:^|\s)(?:-d|--delete)(?:\s|\z)/;
  return 0;
}
sub cfg_git_opts {   # ({name => [values]}, [words], [paths after --]) of a subcommand's arguments; $sv: the short options that take a value; $lv, $lf: the long options that do and the long flags. A long option cut short, as git allows, counts as each known one it begins
  my ($a, $sv, $lv, $lf) = @_; my (%o, @p, @ps, $dd); my %lv = map { $_ => 1 } @$lv; my @known = (@$lv, @$lf);
  for (my $k = 0; $k < @$a; $k++) {
    my $x = $a->[$k];
    if ($dd) { push @ps, $x; next }
    if ($x eq '--') { $dd = 1; next }
    if ($x =~ /^--([^=]+)(?:=(.*))?\z/s) {
      my ($n, $v, $neg) = ($1, $2, 0);
      my @m = grep { $_ eq $n } @known;
      if (!@m && $n =~ /^no-(.+)\z/s) { my $pn = $1; @m = grep { index($_, $pn) == 0 } @known; $neg = 1 if @m }
      @m = grep { index($_, $n) == 0 } @known unless @m;
      @m = ($n) unless @m;
      if ($neg) { for my $m (@m) { delete $o{$m}; push @{$o{"no-$m"}}, 1 } next }
      $v = $a->[++$k] // '' if !defined $v && grep { $lv{$_} } @m;
      push @{$o{$_}}, $v // 1 for @m;
      next;
    }
    if ($x =~ /^-(.+)\z/s) { my @ch = split //, $1; while (@ch) { my $ch = shift @ch; if (index($sv, $ch) >= 0) { push @{$o{$ch}}, (@ch ? join('', @ch) : ($a->[++$k] // '')); last } push @{$o{$ch}}, 1 } next }
    push @p, $x;
  }
  return (\%o, \@p, \@ps);
}
sub cfg_git_plan {   # what a git subcommand rewrites, from its words alone: undef for no file of the working tree, 'all' when that can't be told beforehand, 'alias' for a name that is no builtin, else a list of questions for git
  my ($sub, $a) = @_;
  return 'all' if $CFG_GIT_ALL{$sub};
  return undef if $CFG_GIT_KEEP{$sub};
  my $spec = $CFG_GIT_OPTS{$sub} or return 'alias';
  my ($o, $pp, $ps) = cfg_git_opts($a, @$spec);
  my @p = $sub =~ /^(?:checkout|switch|merge|rebase|cherry-pick|revert|worktree)\z/ ? (map { $_ eq '-' ? '@{-1}' : $_ } @$pp) : @$pp;   # - is the branch before
  my $on = sub { for (@_) { return 1 if $o->{$_} } return 0 };
  my $last = sub { for (@_) { return $o->{$_}[-1] if $o->{$_} } return undef };
  return 'all' if $on->(qw(pathspec-from-file recurse-submodules));
  if ($sub eq 'checkout' || $sub eq 'switch') {
    my $sw = $sub eq 'switch'; my $force = $on->(qw(force f discard-changes merge m));
    return 'all' if $on->(qw(patch p));
    my $to = sub { return $force ? [['index', $_[0], []]] : [['tree', 'HEAD', $_[0]]] };
    if ($sw ? $on->(qw(c C create force-create)) : $on->(qw(b B))) { return @p > 1 ? 'all' : @p ? $to->($p[0]) : $force ? $to->('HEAD') : undef }
    if ($on->('orphan')) { return [['tracked', []]] if $sw; return @p > 1 ? 'all' : @p ? $to->($p[0]) : undef }
    if (@$ps) { return 'all' if $sw || @p > 1; return @p ? [['index', $p[0], $ps]] : [['files', $ps]] }
    if ($on->(qw(detach d))) { return @p > 1 ? 'all' : $to->(@p ? $p[0] : 'HEAD') }
    return $force ? $to->('HEAD') : undef unless @p;
    return [['co1', $p[0], $force, $sw]] if @p == 1;
    return $sw ? 'all' : [['co2', [@p]]];
  }
  if ($sub eq 'restore') {
    return 'all' if $on->(qw(patch p));
    my ($st, $wt) = ($on->(qw(staged S)), $on->(qw(worktree W)));
    return undef if $st && !$wt;
    my @u = (@p, @$ps); return undef unless @u;
    my $src = $last->(qw(source s));
    return defined $src ? [['index', $src, \@u]] : $st ? [['index', 'HEAD', \@u]] : [['files', \@u]];
  }
  if ($sub eq 'reset') {
    return [['index', @p ? $p[0] : 'HEAD', []]] if $on->('hard');
    return @p ? [['tree', 'HEAD', $p[0]]] : [['index', 'HEAD', []]] if $on->(qw(merge keep));
    return undef;   # soft, mixed, with paths or -p: only the index and HEAD move
  }
  if ($sub eq 'stash') {
    my $s = @p ? $p[0] : 'push';
    return undef if $s =~ /^(?:list|show|drop|clear|create|store)\z/;
    if ($s eq 'push' || $s eq 'save') {
      my @u = (($s eq 'push' ? @p[1 .. $#p] : ()), @$ps);
      my @q = (['index', 'HEAD', \@u]); push @q, ['others', ($on->(qw(all a)) ? 'all' : 'std'), \@u] if $on->(qw(include-untracked u all a));
      return \@q;
    }
    return [['stash', $p[1] // 'stash@{0}', 0]] if $s eq 'pop' || $s eq 'apply';
    return [['stash', $p[2] // 'stash@{0}', 1]] if $s eq 'branch';
    return 'all';
  }
  if ($sub eq 'merge') {
    return undef if $on->(qw(continue quit));
    return [['index', 'HEAD', []]] if $on->('abort');
    return [map { ['mtree', $_] } (@p ? @p : ('@{upstream}'))];
  }
  if ($sub eq 'rebase') {
    return undef if $on->(qw(quit edit-todo show-current-patch));
    return 'all' if $on->(qw(abort continue skip root interactive i));   # -i: the todo list, and the editor that writes it, are not read
    my @q = map { ['shell', $_] } (@{$o->{x} || []}, @{$o->{exec} || []});
    my $up = @p ? $p[0] : '@{upstream}';
    push @q, ['tree', 'HEAD', $last->('onto') // $up], ['log', [$up . '..' . (@p > 1 ? $p[1] : 'HEAD')]];
    push @q, ['tree', 'HEAD', $p[1]] if @p > 1;
    return \@q;
  }
  if ($sub eq 'cherry-pick' || $sub eq 'revert') {
    return undef if $on->('quit');
    return 'all' if $on->(qw(abort continue skip));
    return @p ? [['log', [@p]]] : undef;
  }
  if ($sub eq 'am' || $sub eq 'apply') {
    if ($sub eq 'am') { return undef if $on->(qw(quit show-current-patch)); return 'all' if $on->(qw(abort continue skip resolved r)) }
    else { return undef if $on->('cached') || ($on->(qw(check stat numstat summary)) && !$on->('apply')) }
    return [['patch', [@p], $last->('p') // 1, $last->('directory')]];
  }
  if ($sub eq 'clean') {
    return undef if $on->(qw(dry-run n));
    return 'all' if $on->(qw(interactive i));
    return [['others', ($on->('X') ? 'ignored' : $on->('x') ? 'all' : 'std'), [@p, @$ps]]];
  }
  if ($sub eq 'read-tree') {
    return undef unless $on->('u') && !$on->(qw(dry-run n));
    return 'all' if $on->(qw(prefix empty)) || @p > 2 || !@p;
    return @p == 2 ? [['tree', $p[0], $p[1]]] : [['index', $p[0], []]];
  }
  if ($sub eq 'worktree') {
    return [['wtmv', $p[2]]] if @p >= 3 && $p[0] eq 'move';   # the worktree's files land under the new folder (G12-6)
    return undef unless @p && $p[0] eq 'add';
    return undef if $on->(qw(no-checkout orphan));
    return 'all' if @p < 2;
    return [['wt', $p[1], $p[2], $on->(qw(b B))]];
  }
  if ($sub eq 'rm') {
    return undef if $on->(qw(cached dry-run n));
    return [['tracked', [@p, @$ps]]];
  }
  return 'all';
}
sub cfg_git_patch_names {   # the file names a patch or a mailbox of patches changes (diff --git, --- and +++, rename and copy lines), with $strip leading parts taken off and $dir put in front
  my ($t, $strip, $dir) = @_; $strip = 1 unless defined $strip && $strip =~ /^\d+\z/; my %n;
  my $unq = sub { my $s = shift; return $s unless $s =~ /^"(.*)"\z/s; $s = $1; $s =~ s/\\([0-7]{3}|.)/length($1) == 3 ? chr(oct $1) : $1 eq 'n' ? "\n" : $1 eq 't' ? "\t" : $1/ge; utf8::decode($s); return $s };
  my $cut = sub { my ($s, $k) = @_; my @c = grep { length } split m{/+}, $unq->($s); return () if @c <= $k; my $r = join('/', @c[$k .. $#c]); return (defined $dir && length $dir) ? ("$dir/$r") : ($r) };
  for my $l (split /\r?\n/, $t // '') {
    if ($l =~ /^diff --git ("(?:[^"\\]|\\.)*"|\S+) ("(?:[^"\\]|\\.)*"|\S+)\s*\z/) { my ($x, $y) = ($1, $2); $n{$_} = 1 for $cut->($x, $strip), $cut->($y, $strip) }
    elsif ($l =~ /^(?:---|\+\+\+) ("(?:[^"\\]|\\.)*"|[^\t]+?)(?:\t.*)?\z/) { my $f = $1; $n{$_} = 1 for $f eq '/dev/null' ? () : $cut->($f, $strip) }
    elsif ($l =~ /^(?:rename|copy) (?:from|to) (.+)\z/) { $n{$_} = 1 for $cut->($1, 0) }
  }
  return keys %n;
}
sub cfg_git_rel {   # true when a repository at this folder can hold a protected file: the folder is in, above or the same as a protected folder, under the root, or above a Claude config, project or managed folder
  my $T = shift; return 0 unless defined $T && length $T;
  return 1 if cfg_inside_root($T) || protected_target("$T/x") || protected_target("$T/settings.json") || protected_target("$T/.claude/settings.json");
  my $k = cg_path_key($T); return 0 unless defined $k; $k .= '/' unless $k =~ m{/\z};
  pt_init();
  for my $d (map { ($_, real_path($_, '/')) } grep { defined && length } $ENV{CLAUDE_CONFIG_DIR}, $ENV{CLAUDE_PROJECT_DIR}) { my $dk = cg_path_key($d); return 1 if defined $dk && index($dk, $k) == 0 }
  for my $set (@{$PT{managed}}) {   # above a managed settings folder of any system, each system's folders compared in the letter-case rule of that system, as protected_target compares them (X2)
    my ($s, $keys) = @$set; my $tk = managed_key($T, $s) // next; $tk .= '/' unless $tk =~ m{/\z};
    for my $m (@$keys) { return 1 if index("$m/", $tk) == 0 }
  }
  return 0;
}
sub cfg_git_q {   # (exit code, output) of one question to git, asked in $dir with the command's own repository options; dies when git can't start, takes too long or says too much
  my ($dir, $sel, $ge, $userps, @q) = @_; require POSIX;
  my $git = $O{git} // (-x '/usr/bin/git' ? '/usr/bin/git' : 'git');
  my $now = Time::HiRes::time(); $CFG_GITEND //= $now + 8;
  my $secs = $CFG_GITEND - $now; $secs = 3 if $secs > 3; die "git took too long for this command line\n" if $secs <= 0;
  my @argv = map { my $x = $_; utf8::encode($x); $x } ($git, '-C', $dir, @$sel, '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-c', 'core.quotePath=false', '-c', 'log.showSignature=false', @q);
  my %env = map { my ($k, $v) = ($_, $ge->{$_}); utf8::encode($v); ($k => $v) } keys %$ge;
  pipe(my $rin, my $rout) or die "pipe: $!\n";
  my $pid = fork; die "fork: $!\n" unless defined $pid;
  if (!$pid) {
    close $rin; open(STDOUT, '>&', $rout) or POSIX::_exit(127); open(STDIN, '<', '/dev/null'); open(STDERR, '>', '/dev/null');
    git_child_env(); delete @ENV{grep { /^GIT_(?:CONFIG(?:_PARAMETERS|_COUNT|_KEY_\d+|_VALUE_\d+)?|TRACE\w*|EXTERNAL_DIFF|PAGER|EDITOR|SEQUENCE_EDITOR|ASKPASS|SSH\w*)\z/ } keys %ENV};
    delete @ENV{grep { /^GIT_\w+_PATHSPECS\z/ } keys %ENV} unless $userps;   # its own pathspecs use magic, which a literal-pathspecs setting turns off
    @ENV{keys %env} = values %env; $ENV{LC_ALL} = 'C';
    { no warnings; exec { $argv[0] } @argv } POSIX::_exit(127);
  }
  close $rout;
  my ($buf, $fds, $end) = ('', '', Time::HiRes::time() + $secs); vec($fds, fileno($rin), 1) = 1;
  while (1) {
    my $left = $end - Time::HiRes::time();
    if ($left <= 0) { kill 'KILL', $pid; waitpid $pid, 0; close $rin; die "git did not answer within $secs s\n" }
    my $n = select(my $ready = $fds, undef, undef, $left); next if $n <= 0;
    my $got = sysread($rin, my $chunk, 65536); die "read: $!\n" unless defined $got; last unless $got; $buf .= $chunk;
    if (length $buf > 4_194_304) { kill 'KILL', $pid; waitpid $pid, 0; close $rin; die "git's answer was over 4 MB\n" }
  }
  close $rin; waitpid $pid, 0; my $st = $?;
  die "git could not start\n" if ($st >> 8) == 127 || ($st & 127);
  return ($st >> 8, $buf);
}
sub cfg_git_tree {   # [why, what, 'change'] for the protected files a git command (or gh pr checkout, gh pr merge -d, gh repo sync) would rewrite in a working tree
  my ($a, $cur, $unk, $env, $vars, $depth, $c, $gh, $xa) = @_;
  return () if $REPLAY;
  if ($gh) { my ($c0) = grep { !/^-/ } @$a; return () if $CFG_GH_CMD{$c0 // 'help'} && !grep { /^(?:checkout|merge|sync)\z/ } @$a }   # other gh commands leave the clone's files alone; an alias or an extension is read below
  if (!$gh && !$xa) { my ($s0, $r0) = cfg_git_split($a); if (defined $s0 && $CFG_GIT_KEEP{$s0}) { $CFG_GDIRTY = 1 unless cfg_git_pure($s0, $r0); return () } }   # a subcommand that rewrites no file (commit, add, push): only whether it moves refs or the index counts, so its words are not resolved
  my $one = sub { my @v = uniq(map { cfg_expand($_) } cfg_subst($_[0] // '', $vars, $cur)); return (@v == 1 && $v[0] !~ /[\$\x60]/) ? $v[0] : undef };   # a word's one known value
  my @w = map { $one->($_) } @$a; my $odd = (grep { !defined } @w) ? 1 : 0; @w = map { $_ // "\x00" } @w;
  $odd = 1 if $xa;   # xargs adds words the line does not show
  my ($sub, $rest, $g);
  if ($gh) {
    my (@p, @f); my @x = @w;
    while (@x) { my $y = shift @x; if ($y =~ /^(?:-[RsbtF]|--(?:repo|source|branch|subject|body|body-file|author-email|match-head-commit))\z/) { shift @x; next } if ($y =~ /^-/) { push @f, $y; next } push @p, $y }
    if (@p && !$CFG_GH_CMD{$p[0]}) { ($sub, $rest, $g) = ($p[0] eq "\x00" ? 'gh' : "gh $p[0]", [], {C => [], c => [], ps => []}) }   # an alias (gh co is pr checkout) or an extension: what it runs can't be told beforehand (G12-5)
    else {
      return () unless @p >= 2 && (($p[0] eq 'pr' && $p[1] eq 'checkout') || ($p[0] eq 'repo' && $p[1] eq 'sync' && @p == 2)
        || ($p[0] eq 'pr' && $p[1] eq 'merge' && grep { /^(?:-[a-zA-Z]*d[a-zA-Z]*|--delete-branch(?:=true)?)\z/ } @f));   # gh pr merge -d switches the clone to the default branch
      ($sub, $rest, $g) = ("gh $p[0] $p[1]", [], {C => [], c => [], ps => []});
    }
  } else { ($sub, $rest, $g) = cfg_git_split(\@w) }
  ($sub, $rest) = ("\x00", []) if $xa && !$gh && !(defined $sub && length $sub);   # xargs supplies the subcommand
  return () unless defined $sub && length $sub;
  my $moved = $CFG_GDIRTY;
  $CFG_GDIRTY = 1 if $gh || !cfg_git_pure($sub, $rest);   # a tree rewrite later on the line meets refs or an index this one may have moved
  my $plan = ($gh || $sub eq "\x00") ? 'all' : cfg_git_plan($sub, $rest);
  $plan = 'all' if $xa && !$gh && !$CFG_GIT_KEEP{$sub} && (!defined $plan || ref $plan);   # its words come from xargs
  return () unless defined $plan;
  my $hint = $sub eq 'pull' ? 'pull' : '';
  for my $kv (@{$g->{c}}) { next if $kv =~ /^alias\./i || $kv =~ /^(?:color|advice|user|log|pager|commit|push|fetch|gc|init)\.[\w.-]*(?:=|\z)|^core\.(?:quotepath|abbrev|precomposeunicode|pager)(?:=|\z)/i; $odd = 1 }   # another -c setting can change what the command does
  $plan = 'all' if ref $plan && ($odd || $g->{odd});
  if ($moved && ref $plan) { $plan = [['all'], grep { $_->[0] eq 'others' } @$plan]; $hint = 'moved' }
  my %ge; my $unkrepo = 0;
  for my $k (sort keys %$env) {
    next unless $k =~ /^GIT_/;
    if ($k =~ /^GIT_CONFIG/) { $plan = [['all']] if ref $plan; next }
    next unless $k =~ /^GIT_(?:DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|COMMON_DIR|NAMESPACE|CEILING_DIRECTORIES|DISCOVERY_ACROSS_FILESYSTEM|LITERAL_PATHSPECS|GLOB_PATHSPECS|NOGLOB_PATHSPECS|ICASE_PATHSPECS)\z/;
    my $v = $one->($env->{$k}); if (defined $v) { $ge{$k} = $v } else { $unkrepo = 1 }
  }
  my %gv;   # the same names assigned earlier on the line reach git only when exported: asked both ways
  for my $k (grep { /^GIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR)\z/ && !exists $ge{$_} } keys %$vars) { my @v = @{$vars->{$k} || []}; my $v = @v == 1 ? $one->($v[0]) : undef; if (defined $v) { $gv{$k} = $v } else { $unkrepo = 1 } }
  my ($gcwd, $absC) = ($cur, 0);
  for my $d (@{$g->{C}}) { if ($d eq "\x00") { $unkrepo = 1; last } next unless length $d; my $dk = cg_path_key($d) // ''; $absC = 1 if $dk =~ m{^(?:/|[a-z]:/)}i; $gcwd = real_path($d, $gcwd) // $gcwd }
  $unkrepo = 1 if grep { defined $g->{$_} && $g->{$_} eq "\x00" } qw(git-dir work-tree);
  $unkrepo = 1 if $unk && !$absC;
  my $name = $gh ? $sub : $sub eq "\x00" ? 'git' : "git $sub";
  return (["a settings or guard path (code-guard can't tell which folder $name works in: name the folder as a plain path)", $name, 'change']) if $unkrepo;
  my (@hits, %seen);
  for my $ge (\%ge, (%gv ? ({%ge, %gv}) : ())) {
    my @h = eval { cfg_git_ask($plan, $sub, $rest, {g => $g, gcwd => $gcwd, ge => $ge, c => $c, one => $one, depth => $depth, hint => $hint, name => $name, nal => 0, moved => $moved}) };
    if ($@) { my $e = $@; $e =~ s/\s+\z//; note_error("settings rule: asking git about $name failed: " . substr($e, 0, 200)); return (["a settings or guard path (code-guard could not ask git what $name rewrites: " . substr($e, 0, 100) . ')', "$name in $gcwd", 'change']) }
    for my $h (@h) { push @hits, $h unless $seen{$h->[1]}++ }
  }
  return @hits;
}
sub cfg_git_ask {   # the protected files the plan's questions find, asked of git in the repository that holds the folder (or the one the command's options name), as [why, what, 'change']
  my ($plan, $sub, $rest, $x) = @_;
  my ($g, $gcwd, $ge, $name, $hint) = @$x{qw(g gcwd ge name hint)};
  my @sel = map { "--$_=$g->{$_}" } grep { defined $g->{$_} } qw(git-dir work-tree);
  my $T0;
  unless (@sel || defined $ge->{GIT_DIR} || (defined $ENV{GIT_DIR} && length $ENV{GIT_DIR})) {   # no .git above the folder: git stops, nothing is rewritten
    my $d = $gcwd; my $hm = $ENV{HOME} // '';
    return () if $d =~ m{^/(?:home|net)(?:/|\z)} && $hm !~ m{^/(?:home|net)(?:/|\z)};   # automounted: nothing is looked up there, as in real_path
    while (1) { my $gd = ($d =~ s{/+\z}{}r) . '/.git'; utf8::encode($gd); if (-e $gd) { $T0 = $d; last } last if $d !~ m{/[^/]}; $d =~ s{/[^/]*\z}{}; $d = '/' unless length $d }
    return () unless defined $T0;
  }
  my $Q = sub { my $u = shift; return cfg_git_q($gcwd, [@sel, ($u ? @{$g->{ps}} : ())], $ge, $u, @_) };
  my ($rc, $out);
  if (!eval { ($rc, $out) = $Q->(0, 'rev-parse', '--is-inside-work-tree', '--show-prefix'); 1 }) { die $@ if cfg_git_rel($T0 // $gcwd); return () }
  if ($rc) {   # git refused the first question (a repository it calls of dubious ownership, or a broken one): the command itself can make git answer, so where a protected file can be, it is refused (G12-4)
    my $d = $T0 // $gcwd; return () unless cfg_git_rel($d);
    return (['a settings or guard path', "$d, which $name could rewrite (git would not answer code-guard's questions about this repository, so code-guard cannot tell what it changes)", 'change']);
  }
  my ($in, $pre) = split /\n/, $out, -1; my $T;
  if (($in // '') eq 'true') { my $n = () = ($pre // '') =~ m{[^/]+}g; $T = real_path(join('/', $gcwd, ('..') x $n), '/') }
  else { my ($rc2, $top) = $Q->(0, 'rev-parse', '--show-toplevel'); return () if $rc2; $top =~ s/\n\z//; utf8::decode($top); $T = real_path($top, $gcwd) }
  return () unless defined $T;
  if (!ref $plan && $plan eq 'alias') {   # an alias: -c alias.NAME=... on the line, else the repository's own
    return () if $x->{nal} > 3;
    my ($v) = map { /^alias\.\Q$sub\E=(.*)\z/is ? ($1) : () } reverse @{$g->{c}};
    if (!defined $v) { my ($arc, $ao) = $Q->(0, 'config', '--get', "alias.$sub"); $v = $arc ? undef : ($ao =~ s/\n\z//r) }
    if (!defined $v) { $plan = 'all' }   # a git-<name> program: what it rewrites is not known
    elsif ($v =~ /^!(.*)\z/s) { my $sc = $1; return cfg_hits(join(' ', $sc, map { $_ eq "\x00" ? '"$CODE_GUARD_UNKNOWN"' : shq($_) } @$rest), $T, $x->{depth} + 1) }   # a shell alias runs from the top of the tree
    else {
      my ($s2, $r2, $g2) = cfg_git_split([(grep { length } split /\s+/, $v), @$rest]); return () unless defined $s2;
      my $p2 = cfg_git_plan($s2, $r2); return () unless defined $p2;
      $p2 = 'all' if ref $p2 && ($g2->{odd} || grep { $_ eq "\x00" } @$r2);
      my $h2 = $x->{hint}; if ($x->{moved} && ref $p2) { $p2 = [['all'], grep { $_->[0] eq 'others' } @$p2]; $h2 = 'moved' }
      return cfg_git_ask($p2, $s2, $r2, {%$x, name => "git $s2", hint => $h2, nal => $x->{nal} + 1});
    }
  }
  my $rel = cfg_git_rel($T);
  my @Q = ref $plan ? @$plan : (['all']);
  my (%rv, $empty, @hits);
  my $rev = sub {   # the object a name peels to (commit, or tree), undef when git can't resolve the name here (the command stops then too)
    my ($r, $t) = @_; $t //= 'commit'; return undef if !defined $r || $r =~ /^-|\x00|\s/; my $k = "$r\0$t";
    if (!exists $rv{$k}) { my ($rc3, $o) = $Q->(0, 'rev-parse', '-q', '--verify', $r . '^{' . $t . '}'); $rv{$k} = (!$rc3 && $o =~ /^([0-9a-f]{40,64})/) ? $1 : undef }
    return $rv{$k};
  };
  my $etree = sub { $empty //= do { my ($rc3, $o) = $Q->(0, 'hash-object', '-t', 'tree', '--stdin'); (!$rc3 && $o =~ /^([0-9a-f]{40,64})/) ? $1 : die "git gave no empty tree\n" } };
  my $head = sub { $rev->('HEAD') // $etree->() };   # an unborn branch: the empty tree
  my $dwim = sub { my $y = shift; return undef if !defined $y || $y =~ /^-|\x00|\s|[*?\[]/; my ($rc3, $o) = $Q->(0, 'for-each-ref', '--format=%(objectname)', "refs/remotes/*/$y"); my @s = $rc3 ? () : ($o =~ /^([0-9a-f]{40,64})$/mg); return @s == 1 ? $s[0] : undef };   # a branch only one remote has: checkout, switch and worktree add make it
  my @ps = (cfg_inside_root($T) || protected_target("$T/x")) ? () : (':(top,glob,icase)**/settings*.json', ':(top,glob,icase)**/managed-settings*.json', ':(top,glob,icase)**/managed-settings.d/**', ':(top,glob,icase)**/managed-mcp.json', ':(top,glob,icase)**/com.anthropic.claudecode*');
  my $names = sub { my $u = shift; my ($rc3, $o) = $Q->($u, @_); return undef if $rc3; return [grep { length } map { my $y = $_; utf8::decode($y); $y =~ s/^\n+|\n+\z//g; $y } split /\0/, $o] };   # undef when git refuses the question
  my $judge = sub { my ($base, $how, $list) = @_; (my $b2 = $base) =~ s{/+\z}{}; for my $p (@$list) { my $abs = "$b2/$p"; my $why = protected_target($abs) // gi_hit($abs, 0) // next; push @hits, [$why, "$abs, which $name $how", 'change']; return if @hits >= 3 } };
  my $all = sub {   # what the command changes can't be told beforehand: the protected files the repository tracks are named, and the command is refused even when it tracks none, since what it adds is in no list (G7-2); $where: the folder named then (the repository's top)
    my ($where, $why) = @_; $why //= $hint;
    my $how = 'could rewrite (' . ($why eq 'pull' ? 'code-guard cannot tell beforehand what a pull brings: run git fetch on its own first, then git merge or git rebase, which it checks against what was fetched'
      : $why eq 'moved' ? 'a git command before it on the line moves refs or the index, so code-guard cannot tell beforehand what this one changes: run it on its own line'
      : $why eq 'ask' ? "git could not answer code-guard's question about it, as in a partial clone that lacks what the command brings, which code-guard does not fetch: a git show or git diff of that commit fetches it, then run the command again"
      : 'code-guard cannot tell beforehand what it changes') . ')';
    my $l = $names->(0, 'ls-files', '-z', '--full-name', '--', @ps) // die "git ls-files failed\n";
    my $n = @hits; $judge->($T, $how, $l);
    push @hits, ['a settings or guard path', ($where // $T) . ", which $name $how", 'change'] if @hits == $n;
  };
  my $diff = sub { my $l = $names->(@_); if ($l) { $judge->($T, 'would rewrite', $l) } else { $all->(undef, 'ask') } };   # undef when git refused the question
  for my $q (@Q) {
    my ($k, @y) = @$q;
    next if !$rel && $k !~ /\A(?:wt|wtmv|shell)\z/;   # these are judged by the folder they write to
    if ($k eq 'all') { $all->() }
    elsif ($k eq 'shell') { push @hits, cfg_hits($y[0], $T, $x->{depth} + 1) }   # rebase --exec runs it at the top of the tree
    elsif ($k eq 'tree') { my ($A, $B) = (($y[0] eq 'HEAD' ? $head->() : $rev->($y[0], 'tree')), $rev->($y[1], 'tree')); next unless defined $A && defined $B; $diff->(0, 'diff-tree', '-r', '--name-only', '-z', '--no-renames', $A, $B, '--', @ps) }
    elsif ($k eq 'mtree') {   # a merge brings what the other side changed since the merge bases
      my $B = $rev->($y[0]); next unless defined $B;
      my ($H, @M) = ($rev->('HEAD')); if (defined $H) { my ($rc3, $o) = $Q->(0, 'merge-base', '--all', $H, $B); @M = $o =~ /^([0-9a-f]{40,64})$/mg if !$rc3 }
      @M = ($etree->()) unless @M;
      for my $m (@M) { $diff->(0, 'diff-tree', '-r', '--name-only', '-z', '--no-renames', $m, $B, '--', @ps); last if @hits >= 3 }
    }
    elsif ($k eq 'index') { my $C = $y[0] eq 'HEAD' ? $head->() : $rev->($y[0], 'tree'); next unless defined $C; my @u = @{$y[1]}; $diff->(@u ? 1 : 0, 'diff-index', '--name-only', '-z', '--no-renames', $C, '--', @u ? @u : @ps) }
    elsif ($k eq 'files') { my @u = @{$y[0]}; $diff->(@u ? 1 : 0, 'diff-files', '--name-only', '-z', '--', @u ? @u : @ps) }
    elsif ($k eq 'log') { my @r = @{$y[0]}; if (@r && !grep { /^-|\x00|\s/ } @r) { $diff->(0, 'log', '--no-walk=unsorted', '-m', '--format=', '--name-only', '-z', '--no-renames', @r, '--', @ps) } else { $all->() } }
    elsif ($k eq 'others' || $k eq 'tracked') {
      my ($m, $u) = $k eq 'others' ? @y : ('', $y[0]); my @u = @$u;
      my @e = $k eq 'tracked' ? () : $m eq 'ignored' ? ('--others', '-i', '--exclude-standard') : $m eq 'std' ? ('--others', '--exclude-standard') : ('--others');
      my $l = $names->(@u ? 1 : 0, 'ls-files', '-z', '--full-name', @e, '--', @u ? @u : @ps);
      if ($l) { $judge->($T, 'would remove', $l) } else { $all->(undef, 'ask') }
    }
    elsif ($k eq 'stash') {   # the stash's changes to tracked files, its index and the untracked files it saved; stash branch also checks out the commit it was made on
      my ($s, $br) = @y; my $S = $rev->($s); next unless defined $S;
      my ($P, $I, $U) = ($rev->("$S^1"), $rev->("$S^2"), $rev->("$S^3"));
      if (!defined $P) { $all->(); next }
      my @pairs = ([$P, $S]); push @pairs, [$P, $I] if defined $I; push @pairs, [$head->(), $P] if $br;
      my (@l, $bad); for my $pr (@pairs) { my $z = $names->(0, 'diff-tree', '-r', '--name-only', '-z', '--no-renames', @$pr, '--', @ps); if (!$z) { $bad = 1; last } push @l, @$z }
      if (!$bad && defined $U) { my $z = $names->(0, 'ls-tree', '-r', '--name-only', '--full-tree', '-z', $U); if ($z) { push @l, @$z } else { $bad = 1 } }
      if ($bad) { $all->(undef, 'ask') } else { $judge->($T, 'would rewrite', \@l) }
    }
    elsif ($k eq 'co1') {   # checkout X: a commit, else files the index has under that name, else a branch only one remote has
      my ($X, $force, $sw) = @y; my $C = $rev->($X);
      if (!defined $C && !$sw) { my $l = $names->(1, 'ls-files', '-z', '--full-name', '--', $X); if ($l && @$l) { $diff->(1, 'diff-files', '--name-only', '-z', '--', $X); next } }
      $C //= $dwim->($X); next unless defined $C;   # none of these: git stops
      if ($force) { $diff->(0, 'diff-index', '--name-only', '-z', '--no-renames', $C, '--', @ps) } else { $diff->(0, 'diff-tree', '-r', '--name-only', '-z', '--no-renames', $head->(), $C, '--', @ps) }
    }
    elsif ($k eq 'co2') { my @p = @{$y[0]}; my $C = $rev->($p[0], 'tree'); if (defined $C) { $diff->(1, 'diff-index', '--name-only', '-z', '--no-renames', $C, '--', @p[1 .. $#p]) } else { $diff->(1, 'diff-files', '--name-only', '-z', '--', @p) } }
    elsif ($k eq 'patch') {
      my ($files, $strip, $dir) = @y; my @txt; my $c = $x->{c} || {};
      my @src = @$files ? (map { [$_] } @$files) : ((length($c->{here} // '') ? ([undef, $c->{here}]) : ()), (length($c->{hs} // '') ? ([undef, $c->{hs}]) : ()), (map { [$x->{one}->($_) // "\x00"] } @{$c->{in} || []}));
      for my $s (@src) { my $t = defined $s->[0] ? ($s->[0] eq "\x00" ? undef : readable_text(real_path($s->[0], $gcwd))) : $s->[1]; if (!defined $t) { @txt = (); last } push @txt, $t }
      if (!@txt) { $all->(); next }   # a patch on a pipe, or one that can't be read, is not read beforehand
      my %n; for my $t (@txt) { $n{$_} = 1 for cfg_git_patch_names($t, $strip, $dir) }
      $judge->($T, 'would rewrite', [sort keys %n]); $judge->($gcwd, 'would rewrite', [sort keys %n]) if @hits < 3;   # outside a work tree a patch's names start at the folder it runs in
    }
    elsif ($k eq 'wtmv') {   # worktree move: the worktree's files, which code-guard does not list beforehand, land under the new folder (G12-6)
      my $np = real_path($y[0] // '', $gcwd); next unless defined $np;
      if (my $why = protected_target("$np/x")) { push @hits, [$why, "$np, which $name would fill", 'change']; next }
      push @hits, ['a settings or guard path', "$np, which $name would fill with the worktree's files (code-guard does not list them beforehand; a git worktree add there is checked)", 'change'] if cfg_git_rel($np);
    }
    elsif ($k eq 'wt') {   # worktree add: the new tree's files, where they differ from HEAD, land under the new folder
      my ($path, $commit, $newb) = @y; my $np = real_path($path, $gcwd); next unless defined $np;
      if (my $why = protected_target("$np/x")) { push @hits, [$why, "$np, which $name would fill", 'change']; next }
      next unless cfg_git_rel($np);
      if (!defined $commit && !$newb) { my $bn = basename1($path); $commit = (length $bn && defined $rev->("refs/heads/$bn")) ? "refs/heads/$bn" : 'HEAD' }
      my $C = $rev->($commit // 'HEAD') // $dwim->($commit); next unless defined $C;   # an unknown commit: git stops
      my $l = $names->(0, 'diff-tree', '-r', '--name-only', '-z', '--no-renames', $head->(), $C, '--', @ps);
      if ($l) { $judge->($np, 'would write', $l) } else { $all->($np, 'ask') }
    }
    else { $all->() }
    last if @hits >= 3;
  }
  return @hits;
}
my %CFG_PLAIN = map { $_ => 1 } qw(echo printf true false : pwd cd pushd popd export unset set shift read declare local readonly typeset return exit break continue wait sleep type command);
my %CFG_SHELLS = map { $_ => 1 } qw(sh bash zsh dash ksh mksh fish csh tcsh);
my %CFG_INTERP = map { $_ => 1 } qw(python python2 python3 pypy pypy3 node nodejs deno bun ruby perl php lua Rscript swift osascript tclsh groovy kotlin);
my $CFG_SAFEDIR = qr{^(?:/bin|/usr/bin|/usr/local/bin|/opt/homebrew/bin|/sbin|/usr/sbin)/[^/]+$};
my $CFG_DANGER_ENV = qr/^(?:PATH|LD_\w+|DYLD_\w+|BASH_ENV|ENV|LESSOPEN|LESSCLOSE|LESS|PAGER|MANPAGER|GIT_PAGER|RIPGREP_CONFIG_PATH|GREP_OPTIONS|SHELLOPTS|BASHOPTS|IFS|CDPATH|FPATH|PS4|PROMPT_COMMAND)$/;
my $CFG_BENIGN_ENV = qr/^(?:LC_\w+|LANG|LANGUAGE|TZ|COLUMNS|LINES|TERM|NO_COLOR|CLICOLOR|CLICOLOR_FORCE|FORCE_COLOR|GREP_COLORS?|LSCOLORS|LS_COLORS|JQ_COLORS)$/;
my $CFG_DANGER_TEXT = qr/(?<![\w])(?:LESSOPEN|LESSCLOSE|GIT_EXTERNAL_DIFF|GIT_CONFIG(?:_\w+)?|GIT_SSH(?:_COMMAND)?|GIT_ASKPASS|GIT_EDITOR|GIT_EXEC_PATH|GIT_DIR|GIT_WORK_TREE|DEVELOPER_DIR|PERL5LIB|PERL5OPT|PERLLIB|PYTHONPATH|PYTHONSTARTUP|PYTHONHOME|NODE_OPTIONS|RUBYOPT|RUBYLIB|RIPGREP_CONFIG_PATH|BASH_ENV|BASH_FUNC_\w+|ZDOTDIR|DYLD_\w+|LD_PRELOAD|LD_LIBRARY_PATH|SHELLOPTS|PROMPT_COMMAND)(?![\w])/;   # names that change what a reader runs: any mention on the line counts (export, read, eval, a default assignment)
sub cfg_path_safe {   # 1 when a PATH value only adds well-known system and package folders (or the old PATH)
  my $v = shift // ''; my $h = $ENV{HOME} // '';
  for my $d (split /:/, $v, -1) {
    next if $d eq '' || $d =~ /^\$\{?PATH\}?$/; return 0 if $d =~ /[\$\x60]/;
    (my $e = $d) =~ s{^~(?=/|$)}{$h};
    return 0 unless $e =~ m{^(?:/opt/homebrew|/opt/local|/usr|/bin|/sbin|/Library/Apple|/System/Cryptexes)(?:/|$)} || (length $h && $e =~ m{^\Q$h\E/(?:\.local|\.cargo|\.nvm|\.bun|\.volta|\.pyenv|\.rbenv|go|bin)(?:/|$)});
  }
  return 1;
}
sub cfg_env_ok {   # 1 when this environment setting cannot change what a known reader does
  my ($n, $v) = @_; $v //= '';
  return 1 if $n =~ $CFG_BENIGN_ENV;
  return 1 if $n =~ /^(?:HISTFILE|HISTSIZE|SAVEHIST|HISTCONTROL|GIT_TERMINAL_PROMPT|GIT_OPTIONAL_LOCKS)$/;
  return 1 if $n =~ /^(?:GIT_PAGER|PAGER|MANPAGER)$/ && $v =~ /^(?:cat|)$/;
  return 1 if $n eq 'LESS' && $v =~ /^-?[A-Za-z]{0,8}$/;
  return 1 if $n eq 'PATH' && cfg_path_safe($v);
  return 0;
}
my $CFG_DELIM = qr/[\s'"\x60,;()<>|&=:\[\]{}\\]/;
my $CFG_TOKEN = qr/[^\s'"\x60,;()<>|&=:\[\]{}\\]*/;
my %CFG_RPC;   # real_path results for the command being judged
sub cfg_reader_ok {   # 1 when the command is a plain use of a known reader: not run from an odd folder, no environment prefix we can't rule out, no option that runs or writes
  my ($hw, $b, $a, $envn, $envv) = @_;
  my $pyjson = ($b =~ /^python[\d.]*$/ && @{$a || []} >= 2 && $a->[0] eq '-m' && $a->[1] eq 'json.tool') ? 1 : 0;   # python -m json.tool FILE prints it (a second operand would be the output file)
  return 0 unless $CFG_READER{$b} || $b eq 'git' || $pyjson;
  return 0 if $hw =~ m{/} && $hw !~ $CFG_SAFEDIR;
  for my $k (0 .. $#{$envn || []}) { return 0 unless cfg_env_ok($envn->[$k], ($envv || [])->[$k] // '') }
  my @a = @{$a || []};
  if ($pyjson) { return 0 if (grep { !/^-/ } @a[2 .. $#a]) > 1 || grep { /^-[a-zA-Z]*o|^--(?:outfile|output)/ } @a[2 .. $#a]; return 1 }
  if ($b eq 'rg') { return 0 if grep { /^--(?:pre|pre-glob|hostname-bin)(?:=|$)/ } @a }
  elsif ($b eq 'less' || $b eq 'more') { return 0 if grep { /^(?:-[a-zA-Z]*[oOk]|--(?:log-file|LOG-FILE|lesskey-file|lesskey-src|lesskey-content)|\+)/ } @a }
  elsif ($b eq 'sort') { return 0 if grep { /^(?:-[a-zA-Z]*o|--o(?:u(?:t(?:p(?:u(?:t)?)?)?)?)?(?:=|$)|--comp)/ } @a }
  elsif ($b eq 'uniq') { return 0 if (grep { !/^-/ } @a) > 1 }
  elsif ($b eq 'xxd') { return 0 if (grep { !/^-/ } @a) > 1 || grep { /^-[a-zA-Z]*r|^-revert/ } @a }
  elsif ($b eq 'find') {
    return 0 if grep { /^-(?:delete|fprint|fprint0|fprintf|fls)$/ } @a;
    for (my $k = 0; $k < @a; $k++) {   # -exec and -ok run commands: each has to be a reader (or a plain builtin such as echo) too
      next unless $a[$k] =~ /^-(?:exec|execdir|ok|okdir)$/;
      my @cw; $k++; while ($k < @a && $a[$k] !~ /^[;+]$/) { push @cw, $a[$k++] }
      return 0 unless @cw && (cfg_reader_ok($cw[0], basename1($cw[0]), [@cw[1 .. $#cw]], [], []) || ($CFG_PLAIN{basename1($cw[0])} && $cw[0] !~ m{/}));
    }
  }
  elsif ($b eq 'git') { return 0 unless cfg_git_ok(\@a) }
  elsif ($b eq 'file') { return 0 if grep { /^-[a-zA-Z]*C|^--compile$/ } @a }
  elsif ($b eq 'date') { return 0 if grep { /^-[a-zA-Z]*s/ } @a }
  elsif ($b eq 'tree') { return 0 if grep { /^-[a-zA-Z]*o|^--output/ } @a }
  elsif ($b eq 'plutil') { return 0 if grep { /^-/ && !/^(?:-p|-lint|-s|--)$/ } @a }
  elsif ($b =~ /^g?sed$/) {   # a script that only prints, deletes and substitutes; no -i, -f, w, e or r
    return 0 if grep { /^-[a-zA-Z]*[if]/ || /^--(?:in-place|file)/ } @a;
    my (@sc, $e);
    for (my $k = 0; $k < @a; $k++) { my $x = $a[$k]; if ($x =~ /^-[a-zA-Z]*e$/ && defined $a[$k + 1]) { push @sc, $a[++$k]; $e = 1; next } if ($x =~ /^--expression=(.*)$/s) { push @sc, $1; $e = 1; next } next if $x =~ /^-/; unless ($e) { push @sc, $x; $e = 2 } }
    return 0 unless @sc; for my $s (@sc) { return 0 unless cfg_sed_safe($s) }
  }
  elsif ($b =~ /^(?:awk|gawk|mawk|nawk)$/) {   # a program with no system(), pipe, output redirect, program file or include
    my $prog;
    for (my $k = 0; $k < @a; $k++) { my $x = $a[$k]; return 0 if $x =~ /^-[a-zA-Z]*[fi]/ || $x =~ /^--(?:file|include|source|exec|load|lint|dump-variables|debug|profile|pretty-print|in-place)/; if ($x =~ /^-[Fv]$/) { $k++; next } next if $x =~ /^-/; $prog //= $x }
    return 0 unless defined $prog && cfg_awk_safe($prog);
  }
  return 1;
}sub cfg_cp_reads {   # cp, rsync, ditto, zip or tar (create) whose destination we can tell and that is outside the protected set: its sources are only read
  my ($a, $cw, $vars, $b) = @_; $b //= 'cp'; my (@src, $dest); my @in = @{$a || []};
  if ($b =~ /^(?:tar|bsdtar|gtar)$/) {
    my @t = @in; return 0 unless @t && $t[0] =~ /^-?[A-Za-z]+$/; (my $m = shift @t) =~ s/^-//;
    return 0 unless $m =~ /^[cvzjJhpPf]+$/ && $m =~ /c/ && $m =~ /f$/; $dest = shift @t; return 0 unless defined $dest;
    for (my $k = 0; $k < @t; $k++) { my $x = $t[$k]; if ($x eq '-C') { return 0 unless defined $t[$k + 1]; push @src, $t[++$k]; next } if ($x =~ /^--exclude(?:=.*)?$/) { $k++ if $x eq '--exclude'; next } return 0 if $x =~ /^-/; push @src, $x }
  } else {
    my (@p, $end);
    for my $x (@in) {
      if ($end || $x !~ /^-/) { push @p, $x; next } if ($x eq '--') { $end = 1; next }
      if ($b eq 'cp' || $b eq 'ditto') { return 0 unless $x =~ /^-[acfinpPrRvXxHLV]+$/ }
      elsif ($b eq 'rsync') { return 0 unless $x =~ /^-[avzhrltpogDHLPnq]+$/ || $x =~ /^--(?:archive|verbose|compress|human-readable|recursive|times|perms|links|progress|stats|dry-run|exclude=.*|include=.*)$/ }
      elsif ($b eq 'zip') { return 0 unless $x =~ /^-[rqXyj0-9]+$/ }
      else { return 0 }
    }
    return 0 unless @p >= 2; if ($b eq 'zip') { $dest = shift @p; @src = @p } else { $dest = pop @p; @src = @p }
  }
  for my $sp (@src) { my @v = map { cfg_simple_subst($_, $cw) } cfg_subst($sp, $vars, $cw); return 0 if grep { /[\x60]|\$[\w{(]|^-/ } @v }
  my @dv = map { cfg_simple_subst($_, $cw) } cfg_subst($dest, $vars, $cw); return 0 unless @dv;
  for my $d (@dv) {   # every value the destination can have (a default word and the value from the environment) must be outside the protected set
    return 0 if $d =~ /[\$\x60*?\[\]{}]/;
    my $r = real_path(cfg_expand($d), $cw) // return 0;
    return 0 if protected_target($r) || cfg_parent($r) || (($b eq 'ditto' || $b eq 'rsync') && cfg_inside($r));
    if ($b eq 'cp' || $b eq 'ditto' || $b eq 'rsync') { for my $sp (@src) { my $bn = basename1($sp); return 0 if length $bn && protected_target("$r/$bn") } }
  }
  return 1;
}sub cfg_norm { my ($p, $cw) = @_; $p = abspath($p, $cw // '/'); $p = cg_path_walk($p) // $p; my $rt = cg_path_root($p) // ''; $p = substr($p, length $rt); $rt = '/' unless length $rt; my @n; for (split m{/+}, $p) { next if $_ eq '' || $_ eq '.'; if ($_ eq '..') { pop @n } else { push @n, $_ } } return $rt . join('/', @n) }   # .. stops at the root (/, D:/ or //server/share/)
sub cfg_seq {   # {a..c} and {1..9..2}: the words of a brace sequence (at most 64)
  my ($a, $b, $st) = @_; my @r;
  if ($a =~ /^-?\d+$/ && $b =~ /^-?\d+$/) { my $s = ($st && $st != 0) ? abs($st) : 1; if ($a <= $b) { for (my $k = $a; $k <= $b && @r < 513; $k += $s) { push @r, $k } } else { for (my $k = $a; $k >= $b && @r < 513; $k -= $s) { push @r, $k } } }
  elsif ($a =~ /^[A-Za-z]$/ && $b =~ /^[A-Za-z]$/) { my ($x, $y) = (ord $a, ord $b); my $s = ($st && $st != 0) ? abs($st) : 1; if ($x <= $y) { for (my $k = $x; $k <= $y && @r < 513; $k += $s) { push @r, chr $k } } else { for (my $k = $x; $k >= $y && @r < 513; $k -= $s) { push @r, chr $k } } }
  else { return ("{$a..$b}") }
  if (@r > 512) { cfg_cap('a brace sequence over 512 words'); splice @r, 512 }
  return @r;
}
sub cfg_braces {   # {a,b} and {a..c} expansion, at most 128 results (a cut sets the cap flag)
  my @todo = (shift); my @done;
  while (@todo) {
    my $x = shift @todo;
    if ($x =~ /^(.*?)\{([^{}]*,[^{}]*)\}(.*)$/s) { my ($pre, $mid, $post) = ($1, $2, $3); push @todo, map { "$pre$_$post" } split(/,/, $mid, -1) }
    elsif ($x =~ /^(.*?)\{(-?\d{1,6}|[A-Za-z])\.\.(-?\d{1,6}|[A-Za-z])(?:\.\.(-?\d{1,4}))?\}(.*)$/s) { my ($pre, $a, $b, $st, $post) = ($1, $2, $3, $4, $5); push @todo, map { "$pre$_$post" } cfg_seq($a, $b, $st) }
    else { push @done, $x }
    if (@todo + @done > 2048) { cfg_cap('a brace expansion over 2048 words'); last }
  }
  return @done;
}
sub cfg_bracket_end {   # index of the ] that closes the [ at $i, or -1; [:class:], [=x=] and [.x.] groups, and a ] right after [ or [! or [^, belong to the set
  my ($s, $i) = @_; my $n = length $s; my $j = $i + 1;
  $j++ if $j < $n && substr($s, $j, 1) =~ /[!^]/;
  $j++ if $j < $n && substr($s, $j, 1) eq ']';
  while ($j < $n) {
    my $c = substr($s, $j, 1);
    if ($c eq '[' && $j + 1 < $n && substr($s, $j + 1, 1) =~ /[:=.]/) { my $m = substr($s, $j + 1, 1); my $e = index($s, "$m]", $j + 2); if ($e >= 0) { $j = $e + 2; next } }
    return $j if $c eq ']';
    $j++;
  }
  return -1;
}
sub cfg_glob_re {   # [regex, wildcard count] for a glob made of absolute-path components, or undef when it has no wildcard (and $force is not set). \x01 marks a span that could not be resolved. Runs of * collapse into one; a component with more than three wildcards keeps its first and last literal pieces and has [^/]* between them; ** (zsh) matches any number of folders; so no input makes the regex expensive. A wildcard at the start of a name does not match a leading dot unless the line turns that on (setopt globdots, the (D) qualifier).
  my ($g, $force) = @_; return undef unless $force || $g =~ /[*?\[\x01]/; $g =~ s/\x01+/\x01/g; my ($r, $nw) = ('', 0);
  my @comps = split m{/}, $g, -1;
  for my $k (0 .. $#comps) {
    my ($comp, $last) = ($comps[$k], $k == $#comps);
    if ($comp eq "\x01") { $r .= $last ? '.*' : '(?:.*/)?'; $nw++; next }   # a whole component that is unresolved: any number of folders
    if ($comp =~ /^\*{2,}$/ && !$last) { $r .= $CFG_DOTS ? '(?:[^/]+/)*' : '(?:[^./][^/]*/)*'; $nw++; next }
    my (@tok, $i, $m); ($i, $m) = (0, length $comp);   # a token is [is a wildcard, its regex, may it match a leading dot]
    while ($i < $m) {
      my $ch = substr($comp, $i, 1);
      if ($ch eq '*') { $i++ while $i < $m && substr($comp, $i, 1) eq '*'; push @tok, [1, '[^/]*', 0] }
      elsif ($ch eq "\x01") { $i++; push @tok, [1, '[^/]*', 1] }
      elsif ($ch eq '?') { $i++; push @tok, [1, '[^/]', 0] }
      elsif ($ch eq '[') { my $j = cfg_bracket_end($comp, $i); if ($j < 0) { push @tok, [0, '\[', 0]; $i++ } else { my $cls = substr($comp, $i + 1, $j - $i - 1); my $dot = $cls =~ /\./ ? 1 : 0; $cls =~ s/^[!^]/^/; $cls =~ s{\\}{\\\\}g; $cls =~ s/\//\\\//g; my $cre = eval { qr/[$cls]/ } ? "[$cls]" : '[^/]'; push @tok, [1, $cre, $dot]; $i = $j + 1 } }
      elsif ($ch eq '\\' && $i + 1 < $m) { push @tok, [0, quotemeta(substr($comp, $i + 1, 1)), 0]; $i += 2 }
      else { push @tok, [0, quotemeta($ch), 0]; $i++ }
    }
    my $cw = grep { $_->[0] } @tok; my $cr;
    if ($cw > 3) {   # keep what is certain: the literal start and end of the name
      my ($f) = grep { $tok[$_][0] } 0 .. $#tok; my ($l) = grep { $tok[$_][0] } reverse 0 .. $#tok;
      $cr = join('', map { $_->[1] } @tok[0 .. $f - 1]) . '[^/]*' . join('', map { $_->[1] } @tok[$l + 1 .. $#tok]); $cw = 1;
      $cr = '(?!\.)' . $cr if $f == 0 && !$CFG_DOTS && !$tok[0][2];
    } else {
      $cr = join('', map { $_->[1] } @tok);
      $cr = '(?!\.)' . $cr if @tok && $tok[0][0] && !$tok[0][2] && !$CFG_DOTS;
    }
    $nw += $cw; $r .= $cr . ($last ? '' : '/');
  }
  return ("^$r\$", $nw);
}
sub cfg_anchors {   # representative protected paths to match wildcards against (nothing is read from disk)
  pt_init(); my @a;
  for my $h (@{$PT{homes}}) { push @a, "$h/.claude", "$h/.claude/settings.json", "$h/.claude/settings.local.json" }
  for my $r (@{$PT{roots}}) { push @a, "$r/.claude", "$r/.claude/settings.json", "$r/.claude/settings.local.json" }
  for my $g (@{$PT{guards}}) { push @a, $g, map { "$g/$_" } qw(state state/sessions state/log code-guard.pl code-guard-main.pl selftest.pl install.sh uninstall.sh merge-settings.py INSTALL.md settings.snippet.json) }
  push @a, map { "$_/managed-settings.json" } @{$PT{managed_dirs}};
  push @a, map { "$_/settings.json" } @{$PT{cfgdirs}}; push @a, map { "$_/.claude/settings.json" } @{$PT{projdirs}};
  return @a;
}
sub cfg_glob_names {   # [why, what] when a word with wildcards or unresolved spans (\x01) can match a protected path, or a path below the code-guard folder or a managed settings folder
  my ($e, $cw) = @_; my $abs = cfg_norm($e, $cw); my ($re, $nw) = cfg_glob_re($abs); return undef unless defined $re;
  my @anch = cfg_anchors(); pt_init(); my @dirs = (@{$PT{guards}}, @{$PT{managed_dirs}});
  if ($nw > 8) {   # too many wildcards for a regex: the literal pieces must occur in order in a protected path (a necessary condition, so never too lax)
    my @fr = grep { length } split /[*?\x01]|\[[^\]]*\]/, fc($abs);
    for my $a (@anch, map { "$_/x" } @dirs) { my ($p, $ok, $la) = (0, 1, fc $a); for my $f (@fr) { my $q = index($la, $f, $p); if ($q < 0) { $ok = 0; last } $p = $q + length $f } return [(protected_target($a) // cfg_parent($a) // 'a protected path'), $abs] if $ok }
    return undef;
  }
  my $qr = eval { qr/$re/i } or return ['a pattern that code-guard cannot read, in a word that names a Claude Code or guard folder', $abs];
  for my $a (@anch) { return [(protected_target($a) // cfg_parent($a) // 'a protected path'), $abs] if $a =~ $qr }
  if ($abs =~ m{^([^*?\[\x01]*)/}) { my $pre = $1; for my $a ("$pre/.claude/settings.json", "$pre/.claude/settings.local.json") { my $w = protected_target($a); return [$w, $abs] if $w && $a =~ $qr } }   # a wildcard below a folder we can name: that folder's own project settings
  my @cut; my $at = -1; while (($at = index($abs, '/', $at + 1)) >= 0) { push @cut, $at if $at > 0; last if @cut > 40 }
  for my $c (@cut) {   # a prefix cut at a / that is a protected folder: whatever is below it is protected
    my ($pre_re) = cfg_glob_re(substr($abs, 0, $c), 1) or next; my $pq = eval { qr/$pre_re/i } or next;
    for my $d (@dirs) { return [protected_target("$d/x") // 'a protected path', $abs] if $d =~ $pq }
  }
  (my $inst = $abs) =~ s/\[[^\]]*\]|[*?\x01]+/x/g;   # each wildcard run becomes one letter: reaches the project rule (*/.claude/settings.json)
  my $why = protected_target(cfg_norm($inst, $cw)); return $why ? [$why, $abs] : undef;
}
sub cfg_unres {   # the word with each span that could not be resolved (a command substitution, backticks, a braced name, $NAME, $1) replaced by \x01
  my $e = shift; my ($o, $i, $n) = ('', 0, length $e);
  while ($i < $n) {
    my $c = substr($e, $i, 1);
    if ($c eq '$' && substr($e, $i + 1, 1) eq '(') { my $j = cfg_paren_end($e, $i + 1); $o .= "\x01"; $i = $j + 1; next }
    if ($c eq "\x60") { my $j = cfg_bt_end($e, $i); $o .= "\x01"; $i = $j + 1; next }
    if ($c eq '$' && substr($e, $i + 1, 1) eq '{') { my $j = index($e, '}', $i + 2); $j = $n - 1 if $j < 0; $o .= "\x01"; $i = $j + 1; next }
    if ($c eq '$' && substr($e, $i + 1) =~ /^([A-Za-z_]\w*|[0-9@*#?\$!-])/) { $o .= "\x01"; $i += 1 + length($1); next }
    $o .= $c; $i++;
  }
  return $o;
}

sub cfg_cwdsyn {   # ~+ , ~- , $(pwd) and backtick pwd in a word, resolved against the folder the line has cd'ed into
  my ($x, $cw, $vars) = @_; return $x unless defined $cw && $x =~ /~[+-]|pwd/;
  my $old = ($vars && $vars->{OLDPWD} && @{$vars->{OLDPWD}}) ? $vars->{OLDPWD}[-1] : undef;
  $x =~ s{^~\+(?=/|$)}{$cw}; $x =~ s{^~-(?=/|$)}{$old} if defined $old;
  $x =~ s{\$\(\s*pwd\s*\)|\x60\s*pwd\s*\x60}{$cw}g;
  return $x;
}
sub cfg_folder_anchors { return grep { !/\.(?:json|pl|sh|py|md)$/i } cfg_anchors() }
sub cfg_cd {   # the folder after cd, pushd or popd, or undef when it cannot be told; a glob or unresolved span gives the first protected folder it can denote
  my ($b, $a, $cw, $vars, $dst) = @_; my @args = @{$a || []};
  shift @args while @args && $args[0] =~ /^-[LPe@]+$/;
  if ($b eq 'popd') { return @$dst ? pop @$dst : undef }
  return undef if $b eq 'pushd' && !@args;
  if (@args == 2 && $b ne 'popd') { my ($o, $n) = @args; my $t = $cw; return undef unless defined $t && length $o && $t =~ s/\Q$o\E/$n/; push @$dst, $cw if $b eq 'pushd'; return real_path($t, '/') }   # zsh: cd old new
  my $d = @args ? shift(@args) : '~'; return undef if @args;
  push @$dst, $cw if $b eq 'pushd' && defined $cw;
  if ($d eq '-') { my @o = @{$vars->{OLDPWD} || []}; return @o ? $o[-1] : undef }
  $d = cfg_cwdsyn($d, $cw, $vars); my @v = cfg_subst($d, $vars, $cw);
  my $one = sub {   # the folder one value of the word names
    my $e = cfg_expand(shift); return undef unless length $e;
    if ($e =~ /[\$\x60*?\[{(]/) {
      my $u = cfg_unres(join('', map { cfg_alts($_) } $e)); my $abs = cfg_norm($u, $cw); my ($re) = cfg_glob_re($abs, 1);
      return undef unless defined $re; my $qr = eval { qr/$re/i } or return undef;
      for my $f (cfg_folder_anchors()) { return $f if $f =~ $qr }
      return undef;
    }
    if ($e !~ m{^(?:/|\.\.?(?:/|$)|~)} && (length($ENV{CDPATH} // '') || ($vars->{CDPATH} && @{$vars->{CDPATH}}))) {   # CDPATH can send a relative cd to another folder: the first entry that has it
      for my $p (split /:/, join(':', grep { length } ($ENV{CDPATH} // ''), @{$vars->{CDPATH} || []})) {
        my $pe = cfg_expand($p); next if $pe =~ /[\$\x60*?\[{]/; my $r = real_path("$pe/$e", $cw);
        return $r if defined $r && (-d $r || protected_target("$r/x") || cfg_parent($r));
      }
      return undef;
    }
    return real_path($e, $cw);
  };
  return $one->($v[0]) if @v == 1;
  my @got;
  for my $x (@v) { my $r = $one->($x) // next; return $r if protected_target("$r/x") || cfg_parent($r) || cfg_inside($r); push @got, $r }   # several values (a default word and the value from the environment): the first that is a protected folder or holds one, as for a glob, since the words after the cd are judged in it
  $CFG_UNKCWD = 1 if @got;   # none is: the first folder (the environment's value comes first) is a guess, so a bare settings or guard name after the cd is still judged as if the folder could hold one
  return $got[0];   # ../ and the relative names after the cd are judged from that folder, not from the one before the cd
}
sub cfg_run_simple {   # what echo, printf, dirname, basename or pwd prints for plain words, or undef
  my ($cm, $ar, $cw) = @_; my @w;
  while ($ar =~ /\G\s*(?:'([^']*)'|"((?:[^"\\]|\\.)*)"|((?:[^\s'"\\]|\\.)+))/gc) { my $t = defined $1 ? $1 : defined $2 ? do { my $x = $2; $x =~ s/\\(["\\])/$1/g; $x } : do { my $x = $3; $x =~ s/\\(.)/$1/g; $x }; push @w, $t }
  return undef if $ar =~ /\G\s*\S/gc;
  my $esc = sub { my $s = shift; $s =~ s/\\x([0-9a-fA-F]{1,2})/chr(hex $1)/ge; $s =~ s/\\0?([0-7]{1,3})/chr(oct $1)/ge; my %e = (n => "\n", t => "\t", r => "\r", a => "\a", b => "\b", f => "\f", v => "\x0b", '\\' => '\\'); $s =~ s/\\([ntrabfv\\])/$e{$1}/g; $s };
  my $out;
  if ($cm eq 'echo') { my $ee = 0; while (@w && $w[0] =~ /^-[neE]+$/) { $ee = 1 if $w[0] =~ /e/; shift @w } $out = join(' ', @w); $out = $esc->($out) if $ee }
  elsif ($cm eq 'printf') { return undef unless @w; my $f = $esc->(shift @w); my @args = @w; my $res = ''; my $guard = 0;
    for (1 .. 50) { my $used = 0; (my $one = $f) =~ s{%([sbdic%])}{ my $c = $1; $c eq '%' ? '%' : do { $used++; my $v = @args ? shift(@args) : ''; $c eq 'b' ? $esc->($v) : $c eq 'd' || $c eq 'i' ? int($v || 0) : $c eq 'c' ? substr($v, 0, 1) : $v } }ge; $res .= $one; last unless @args && $used }
    $out = $res }
  elsif ($cm eq 'dirname') { return undef unless @w == 1; ($out = $w[0]) =~ s{/+$}{} if $w[0] ne '/'; $out = $w[0] eq '/' ? '/' : ($out =~ s{/[^/]*$}{} ? (length $out ? $out : '/') : '.') }
  elsif ($cm eq 'basename') { return undef unless @w >= 1 && @w <= 2; ($out = $w[0]) =~ s{/+$}{}; $out =~ s{^.*/}{}; $out =~ s/\Q$w[1]\E$// if defined $w[1] && length $w[1] && $out ne $w[1] }
  elsif ($cm eq 'pwd') { return undef unless defined $cw && !@w; $out = $cw }
  elsif ($cm eq 'date') { return undef if grep { !/^\+/ } @w; return undef if @w > 1; my $f = @w ? substr($w[0], 1) : '%a %b %e %H:%M:%S %Z %Y'; $f =~ s/%[-_0^#]*[A-Za-z%+]/0/g; $out = $f }
  elsif ($cm eq 'whoami') { return undef if @w; my ($un) = cfg_pwu(); return undef unless defined $un; $out = $un }
  elsif ($cm eq 'uuidgen') { return undef if @w; $out = '0' }
  else { return undef }
  $out =~ s/\n+$//; return $out;
}
sub cfg_simple_subst {   # command substitutions of echo, printf, dirname, basename and pwd over plain words are replaced by what they print
  my ($p, $cw) = @_; return $p unless $p =~ /\$\(|\x60/;
  for (1 .. 6) {
    my $changed = 0;
    $p =~ s{\$\(\s*(echo|printf|dirname|basename|pwd|date|whoami|uuidgen)\b([^()\x60;&|<>]*)\)|\x60\s*(echo|printf|dirname|basename|pwd|date|whoami|uuidgen)\b([^()\x60;&|<>]*)\x60}{ my $orig = $&; my ($cm, $ar) = defined $1 ? ($1, $2) : ($3, $4); my $r = cfg_run_simple($cm, $ar, $cw); defined $r ? do { $changed = 1; $r } : $orig }ge;
    last unless $changed;
  }
  return $p;
}
sub cfg_alts {   # zsh (a|b) groups as brace sets, and a glob qualifier such as (D) or (N) at the end of a word dropped
  my $x = shift; my $n = 0;
  while ($n++ < 8 && $x =~ s/\(([^()|,{}\/]*(?:\|[^()|,{}\/]*)+)\)/'{' . join(',', split(m{\|}, $1, -1)) . '}'/e) { }
  while ($n++ < 12 && $x =~ s/(?<=[^\/(])\((?:#q)?[A-Za-z.^\/=@*+<>0-9-]*\)$//) { }
  return $x;
}
sub cfg_names_word {   # [why, what] when one word of a command names a protected path; $lit: the word has no unquoted wildcard, brace or expansion, so its characters are what they are
  my ($x, $cw, $vars, $force, $lit) = @_; return undef unless defined $x && length $x && length $x < 4096;
  return undef if $x =~ m{^[A-Za-z][A-Za-z0-9+.-]*://} && $x !~ m{^file://}i;   # a URL is not a path
  cfg_tick();
  my $xt = $x =~ /[\$\x60]/ ? cfg_unres($x) : $x;   # blanks inside a command substitution do not make the word a sentence
  my $xw = cg_path_walk($xt) // $xt;   # on windows D:\x y, \\server\share\x y and ..\x y are paths as well (W1)
  if (!$force && $xt =~ /\s/ && $xw !~ m{^(?:~|\x01|\.\.?/)} && !length(cg_path_root($xw) // '')) {   # a sentence or a program text, not a path: cfg_text_names looks inside it; a relative path with a few blanks in a folder name is still a path
    return ((cg_path_walk($x) // $x) =~ m{^([^/]*)/} && ($1 =~ tr/ //) <= 2 && length($x) < 400 && $x !~ /['"\x60;|&<>(),=]/) ? cfg_one($x, $cw, $lit) : undef;
  }
  my @cand = ($x);
  if ($x =~ /^-/) { if ($x =~ /^-[^=]*=(.+)$/s) { @cand = ($1) } elsif ($x =~ /^-[A-Za-z]{1,3}([\/~\$.].*)$/s) { @cand = ($1) } else { return undef } }   # --opt=value and -oPATH
  elsif ($x =~ /^[A-Za-z_][\w-]*=(.+)$/s) { push @cand, $1 }                      # of=PATH, NAME=PATH
  push @cand, grep { m{^(?:/|~|\$|\.\.?/)} } map { split /[:,]/ } grep { /[:,]/ } @cand;   # lists of paths: only the pieces that look like paths (a sed script such as s/:.*// is not one)
  for my $cd (@cand) {
    next if $cd =~ /^[\w-]+$/ && !cfg_hot($cw) && !$CFG_UNKCWD;   # an ordinary word cannot reach a protected path unless the folder we are in is one
    my $c2 = cfg_cwdsyn($cd, $cw, $vars);
    for my $q (cfg_subst($c2, $vars, $cw)) { for my $e ($lit ? ($q) : cfg_braces(cfg_alts($q))) { my $r = cfg_one($e, $cw, $lit); return $r if $r } }
    if ($CFG_UNKCWD && $cd =~ m{^(?:\./)?(?:settings[\w.-]*\.json|prompt\.json|code-guard[\w.-]*)$}i) {   # the folder is unknown: it may be the one that holds settings
      pt_init(); for my $alt (map { "$_/.claude" } @{$PT{homes}}) { my $r = cfg_one($cd, $alt); return $r if $r }
    }
  }
  return undef;
}
sub cfg_one {   # one expanded word: [why, what] when it names a protected path (or the folder that holds a settings file)
  my ($w, $cw, $lit) = @_; return undef unless defined $w && length $w;
  cfg_tick();   # a path to look up is a unit of work, as a word is: a word with many values costs one each
  my $e = cfg_expand($w);
  if ($e =~ /[\$\x60]/) {   # a variable or substitution we could not resolve: judge by the literal tail, and with each unresolved span as a wildcard
    my $l = fc(cg_path_walk($e) // $e);   # on windows a \ separates, so the tail rules below see /
    return ['your user settings file', $e] if $l =~ m{\.claude/settings[^/]*\.json$};
    return ['the code-guard folder', $e] if $l =~ m{(?:^|/)code-guard(?:/|$)};
    return undef if $e =~ m{^[\$\x60]};   # starts with an unresolved span: only the tail rules above
    my $u = cfg_unres($e); return $u =~ /\x01/ ? cfg_glob_names($u, $cw) : undef;
  }
  return cfg_glob_names($e, $cw) if !$lit && $e =~ /[*?\[]/;
  my $nf = ($CFG_NOFINAL && $e !~ m{/$}) ? 1 : 0; my $k = ($cw // '') . "\0" . $nf . "\0" . $e; my $r = exists $CFG_RPC{$k} ? $CFG_RPC{$k} : ($CFG_RPC{$k} = real_path($e, $cw, $nf));
  return undef unless defined $r;
  my $why = protected_target($r) // cfg_parent($r); return $why ? [$why, $r] : undef;
}
my %CFG_HOTC;   # cfg_hot results by folder
sub cfg_hot {   # the folder we are in is protected: any bare name in it reaches a protected path
  my $cw = shift; return 0 unless defined $cw && length $cw; return $CFG_HOTC{$cw} if exists $CFG_HOTC{$cw};
  my $r = real_path($cw, '/'); return $CFG_HOTC{$cw} = (defined $r && protected_target("$r/x")) ? 1 : 0;
}
sub cfg_projects_ok {   # a path under .claude/projects once ../ and ./ are applied: those tokens are not a settings or guard path; $bare: the projects folder itself counts too
  my ($p, $bare) = @_; my @n; for (split m{/+}, cg_path_walk($p) // $p) { next if $_ eq '' || $_ eq '.'; if ($_ eq '..') { pop @n } else { push @n, fc $_ } }
  for my $i (0 .. $#n - ($bare ? 1 : 2)) { return 1 if $n[$i] eq '.claude' && $n[$i + 1] eq 'projects' }
  return 0;
}sub cfg_strip_projects {   # blank out path tokens that sit under .claude/projects once ../ is applied
  my $t = shift; my @cut; my $hasdd = $t =~ m{(?:^|[\s'"/(\[,=+])\.\.(?:[/'"\s,)\]+]|$)} ? 1 : 0;
  while ($t =~ m{\.claude/projects(?:/|(?![\w.-]))}ig) {
    my $i = $-[0]; my $j = $+[0];
    my $l0 = $i > 600 ? $i - 600 : 0; my $w = substr($t, $l0, $i - $l0); my $lft = $w =~ /\A.*$CFG_DELIM/s ? substr($w, $+[0]) : $w;
    my ($rgt) = substr($t, $j, 600) =~ /\A($CFG_TOKEN)/; $rgt //= '';
    my $pth = $lft . substr($t, $i, $j - $i) . $rgt;
    push @cut, [$i - length($lft), $j + length($rgt)] if cfg_projects_ok($pth) || (!$hasdd && cfg_projects_ok($pth, 1));   # the folder itself only when no ../ appears anywhere in the text
  }
  substr($t, $_->[0], $_->[1] - $_->[0]) = ' ' for reverse @cut;
  return $t;
}
sub cfg_text_pair {   # inline code that mentions .claude together with settings or code-guard as separate tokens, leaving out paths under .claude/projects, joined '.claude', 'projects' parts and settings files of other folders
  my $t = shift // ''; return 0 unless $t =~ /\.claude/i;
  $t = cfg_strip_projects($t);
  unless ($t =~ m{(?:^|[\s'"/(\[,=])\.\.(?:[/'"\s,)\]]|$)}) { $t =~ s{\.claude(?:['"]\s*(?:,|/|\+)\s*['"]|['"]?\s*\.joinpath\(\s*['"])projects(?![\w-])}{ }gi }
  $t =~ s#((?:[\w.~\$\{\}-]+/)*)([\w.\$\{\}-]+)/settings(?:\.local)?\.json(?![\w-])# my ($all, $pre, $par) = ($&, $1, $2); ($par eq '.claude' || $par =~ /[\$\{\}]/ || "$pre$par" =~ m{(?:^|/)\.\.(?:/|$)}) ? $all : ' ' #ge;
  return 0 unless $t =~ /\.claude(?![\w-])/i;
  return $t =~ /(?<![\w-])(?:settings|code-guard)(?!\w)/i ? 1 : 0;
}sub cfg_text_names {   # [why, what] when text (inline code, a here-document, a longer word) names a protected path; with $pair, also when .claude and settings or code-guard are separate tokens
  my ($text, $cw, $vars, $pair) = @_; return undef unless defined $text && length $text;
  my $t = $text; my $home = $ENV{HOME} // '';
  $t =~ s{\$env\(HOME\)}{$home}g;   # tcl (expect)
  if ($t =~ /\.claude|code-guard|claudecode|claude-code/i) {
    $t =~ s{(?<![\w/.~-])~(?=/)}{$home}g; $t =~ s{\$\{HOME\}|\$HOME\b}{$home}g;
    my (%seen, $n);
    FRAG: for my $frag ('.claude', 'code-guard', 'claudecode', 'claude-code') {
      while ($t =~ /\Q$frag\E/ig) {
        my $i = $-[0];
        my $l0 = $i > 600 ? $i - 600 : 0; my $w = substr($t, $l0, $i - $l0); my $lft = $w =~ /\A.*$CFG_DELIM/s ? substr($w, $+[0]) : $w;
        my ($rgt) = substr($t, $i, 600) =~ /\A($CFG_TOKEN)/; $rgt //= '';
        my $tok = $lft . $rgt; $tok =~ s/\.+\z//; next if $seen{$tok}++; return ['text that names more than 5000 different .claude or code-guard paths, more than the guard can check', 'text'] if ++$n > 5000;
        next unless $tok =~ m{/};   # a lone .claude or settings is a name, not a path: the pair rule judges inline code
        my $r = cfg_names_word($tok, $cw, $vars); return $r if $r;
      }
    }
  }
  if ($pair) {   # inline code: string literals that are relative paths with .. or wildcard patterns are matched against the protected paths
    my $n2 = 0;
    while ($t =~ /(["'])((?:(?!\1)[^\\\n]|\\.){1,400})\1/g) {
      my $lit = $2; next unless $lit =~ m{/} || $lit =~ /settings/i;
      my $isrel = $lit =~ m{(?:^|/)\.\.(?:/|$)} ? 1 : 0; my $isglob = ($lit =~ /[*?\[]/ && $lit !~ /^\s*[\^(]/) ? 1 : 0;
      next unless $isrel || $isglob;
      return ['inline code with more than 300 relative or wildcard path literals, more than the guard can check', 'inline code'] if ++$n2 > 300;
      my $e = $lit; $e =~ s{^~(?=/)}{$home}; $e =~ s/\\(.)/$1/g unless $isglob;
      my $r = cfg_names_word($e, $cw, $vars, 0, $isglob ? 0 : 1); return $r if $r;
    }
  }
  return ['inline code that mentions .claude together with settings or code-guard', 'inline code'] if $pair && cfg_text_pair($text);
  return undef;
}
sub cfg_code_args {   # the inline code a command runs: interpreter -c/-e values, shell -c, eval, awk and sed programs, vim commands, sql
  my ($b, $a) = @_; my @a = @{$a || []}; my @code;
  (my $ib = $b) =~ s/^(python)[\d.]*$/$1/;
  if (my $cf = $CFG_CODEFLAG{$ib}) { for my $k (0 .. $#a) { push @code, $a[$k + 1] if $a[$k] =~ $cf && defined $a[$k + 1] } }
  elsif ($CFG_SHELLS{$b}) { for my $k (0 .. $#a) { if ($a[$k] =~ /^-[a-zA-Z]*c[a-zA-Z]*$/ && defined $a[$k + 1]) { push @code, $a[$k + 1]; last } } }
  elsif ($b eq 'eval') { push @code, join(' ', @a) }
  elsif ($b =~ /^(?:lua|Rscript|groovy)$/) { for my $k (0 .. $#a) { push @code, $a[$k + 1] if $a[$k] eq '-e' && defined $a[$k + 1] } }
  elsif ($b =~ /^(?:awk|gawk|mawk|nawk|sed|gsed)$/) { for my $k (0 .. $#a) { push @code, $a[$k + 1] if $a[$k] =~ /^-[a-zA-Z]*e$/ && defined $a[$k + 1] } my @f = grep { !/^-/ } @a; push @code, $f[0] if @f && !grep { /^-[a-zA-Z]*e$|^-[a-zA-Z]*f$/ } @a }
  elsif ($b =~ /^(?:ed|ex|vi|vim|nvim|view)$/) { for my $k (0 .. $#a) { push @code, $a[$k + 1] if $a[$k] =~ /^-[a-zA-Z]*c$/ && defined $a[$k + 1]; push @code, $a[$k] if $a[$k] =~ /^\+./ } }
  elsif ($b eq 'sqlite3') { my @f = grep { !/^-/ } @a; push @code, @f[1 .. $#f] if @f > 1 }
  if (my $at = $CFG_CODEATT{$ib}) { for my $x (@a) { push @code, $1 if $x =~ $at } }
  return @code;
}
sub cfg_stdin_exec {   # 1 when the command takes its program, or the commands it runs, from standard input
  my ($b, $a, $c) = @_; my @a = @{$a || []};
  return 0 if length($c->{here} // '') || length($c->{hs} // '') || @{$c->{in} || []};   # its input is a body or file that is read on its own
  return 1 if $b eq 'parallel' || $b =~ /^(?:crontab|at|batch)$/;
  if ($b eq 'xargs') {
    for (my $k = 0; $k < @a; $k++) { my $x = $a[$k]; if ($x =~ /^-[IJELnPsda]$/) { $k++; next } next if $x =~ /^-/; return cfg_reader_ok($x, basename1($x), [@a[$k + 1 .. $#a]], []) ? 0 : 1 }
    return 0;
  }
  my $sh = $CFG_SHELLS{$b}; (my $ib = $b) =~ s/^(python)[\d.]*$/$1/; my $ip = $CFG_INTERP{$ib}; return 0 unless $sh || $ip;
  return 0 if grep { /^(?:--version|-V|-v|--help|-h)$/ } @a;
  if ($sh) { return 0 if grep { /^-[a-zA-Z]*c[a-zA-Z]*$/ } @a }
  elsif (my $cf = $CFG_CODEFLAG{$ib}) { return 0 if grep { $_ =~ $cf } @a }
  else { return 0 if grep { $_ eq '-e' || $_ eq '-c' } @a }
  my @f = grep { !/^-/ || $_ eq '-' } @a;
  return 1 if !@f || (grep { $_ eq '-' } @f) || (grep { $_ eq '-s' } @a);
  return 0;
}
my %CFG_WRAP = (   # programs that run another program as their last argument: [options that take a value, leading words to drop after the options]
  nohup => [undef, 0], time => [undef, 0], command => [undef, 0], builtin => [undef, 0], setsid => [undef, 0], exec => [qr/^-a$/, 0],
  nice => [qr/^-n$/, 0], timeout => [qr/^(?:-[ks]|--kill-after|--signal)$/, 1], gtimeout => [qr/^(?:-[ks]|--kill-after|--signal)$/, 1],
  caffeinate => [qr/^-[tw]$/, 0], stdbuf => [qr/^-[ioe]$/, 0], taskpolicy => [qr/^-[cdglpt]$/, 0], arch => [qr/^-[ed]$/, 0],
  xcrun => [qr/^-{1,2}(?:sdk|toolchain|log)$/, 0], 'sandbox-exec' => [qr/^-[fpnD]$/, 0], watch => [qr/^-n$/, 0],
  script => [qr/^-[Ft]$/, 1], xargs => [qr/^-[IJLnPsdEa]$/, 0], sudo => [qr/^-[ugCDhprtUT]$/, 0], doas => [qr/^-[uC]$/, 0], ionice => [qr/^(?:-[cnpPu]|--(?:class|classdata|pid|pgid|uid))$/, 0],
);
sub cfg_unwrap {   # the program a wrapper runs: ([its words], [env names], [env values], wrapper name) once the shell keywords, NAME=value prefixes and wrapper programs in front of it are peeled off
  my @w = @_; my (@en, @ev, $wr, @cd);
  while (@w) {
    my $x = $w[0];
    if ($x =~ /^([A-Za-z_]\w*)\+?=(.*)$/s) { push @en, $1; push @ev, $2; shift @w; next }
    if ($CFG_KEYWORD{$x} && $x ne 'in') { shift @w; next }
    my $hb = basename1($x);
    if ($hb eq 'env') {
      $wr = defined $wr ? "$wr env" : 'env'; shift @w;
      while (@w && ($w[0] =~ /^-/ || $w[0] =~ /^[A-Za-z_]\w*=/)) {
        my $o = shift @w;
        if ($o =~ /^([A-Za-z_]\w*)=(.*)$/s) { push @en, $1; push @ev, $2; next }
        last if $o eq '--';
        if ($o =~ /^--(chdir|unset|split-string)(?:=(.*))?\z/s) {   # a long option's value is joined by = or the next word; --chdir: the program runs in that folder (G12-2)
          my ($n, $v) = ($1, $2);
          if ($n eq 'split-string') { unshift @w, $v if defined $v; return (\@w, \@en, \@ev, 'env -S', 1, \@cd) }
          $v //= shift(@w) // ''; push @cd, $v if $n eq 'chdir'; next;
        }
        next if $o =~ /^--/;
        my @ch = split //, substr($o, 1);   # short options, several in one word (-iC DIR): C, u, P and S take the rest of the word or the next one
        while (@ch) { my $ch = shift @ch; next unless $ch =~ /\A[CuPS]\z/; if ($ch eq 'S') { unshift @w, join('', @ch) if @ch; return (\@w, \@en, \@ev, 'env -S', 1, \@cd) } my $v = @ch ? join('', @ch) : (shift(@w) // ''); @ch = (); push @cd, $v if $ch eq 'C' }
      }
      next;
    }
    my $t = $CFG_WRAP{$hb};
    if ($t && !($hb eq 'command' && @w > 1 && $w[1] =~ /^-[vV]/)) {
      $wr = defined $wr ? "$wr $hb" : $hb; shift @w;
      while (@w && $w[0] =~ /^-/) { my $o = shift @w; last if $o eq '--'; shift @w if $t->[0] && $o =~ $t->[0] && @w }
      for (1 .. $t->[1]) { shift @w if @w }
      next;
    }
    last;
  }
  return (\@w, \@en, \@ev, $wr, undef, \@cd);
}
sub cfg_sed_safe {   # 1 when a sed script only prints, deletes and substitutes: no w, W, e, r, R or f command and no w or e flag
  my $s = shift; my ($n, $i) = (length $s, 0); return 0 if $n > 2000;
  while ($i < $n) {
    my $ch = substr($s, $i, 1);
    if ($ch =~ /[\s;{}]/) { $i++; next }
    if ($ch eq '#') { my $j = index($s, "\n", $i); $i = $j < 0 ? $n : $j; next }
    if ($ch eq '!') { $i++; next }
    if ($ch =~ /[0-9\$,~+]/) { $i++; next }
    if ($ch eq '/' || $ch eq '\\') { my $d = $ch eq '\\' ? substr($s, $i + 1, 1) : '/'; return 0 if $d eq '' || $d =~ /[\s\w]/; $i += $ch eq '\\' ? 2 : 1; while ($i < $n && substr($s, $i, 1) ne $d) { $i += substr($s, $i, 1) eq '\\' ? 2 : 1 } $i++; $i++ while $i < $n && substr($s, $i, 1) =~ /[IM]/; next }
    if ($ch =~ /^[pPdDnNqQ=gGhHxlz]$/) { $i++; next }
    if ($ch eq 's' || $ch eq 'y') { my $d = substr($s, $i + 1, 1); return 0 if $d eq '' || $d =~ /[\s\\\w]/; $i += 2; for (1 .. 2) { while ($i < $n && substr($s, $i, 1) ne $d) { $i += substr($s, $i, 1) eq '\\' ? 2 : 1 } $i++ } if ($ch eq 's') { while ($i < $n && substr($s, $i, 1) =~ /[gpiImM0-9]/) { $i++ } return 0 if $i < $n && substr($s, $i, 1) =~ /[we]/ } next }
    if ($ch =~ /[aic]/) { my $j = index($s, "\n", $i); $i = $j < 0 ? $n : $j; next }
    if ($ch =~ /[btT:]/) { $i++; $i++ while $i < $n && substr($s, $i, 1) !~ /[;\n}]/; next }
    return 0;
  }
  return 1;
}
sub cfg_awk_safe {   # 1 when an awk program has no system(), pipe or output redirect
  my $p = shift; return 0 if length $p > 4000; (my $t = $p) =~ s/"(?:[^"\\\n]|\\.)*"/""/g;
  return 0 if $t =~ /\bsystem\s*\(|\||\bgetline\b[^;}\n]*\|/ || $t =~ /\b(?:print|printf)\b[^;}\n]*>/;
  return 1;
}
sub cfg_inline {   # the program text of sh -c 'text' (bash, zsh, dash, ksh) and eval 'text', with the operands left after it; empty when the shell has an option that changes what runs
  my ($b, $a) = @_; my @a = @{$a || []};
  if ($b eq 'eval') { return () unless @a && $a[0] !~ /^-/; return (join(' ', @a), []) }
  return () unless $CFG_SHELLS{$b} && $b !~ /^(?:fish|csh|tcsh)$/;
  for (my $k = 0; $k < @a; $k++) { return () unless $a[$k] =~ /^-([a-zA-Z]+)$/; my $f = $1; if ($f =~ /c/) { return () if $f =~ /[^celuxfvn]/ || !defined $a[$k + 1]; return ($a[$k + 1], [@a[$k + 2 .. $#a]]) } return () if $f =~ /[^eluxfvn]/ }
  return ();
}my %CFG_CONTENT = map { $_ => 1 } qw(jq cat tac head tail less more sort uniq cut tr rev nl fold column od strings comm);   # readers whose output is the file's text, not its name
sub cfg_mv_ok {   # mv whose sources are not settings, guard or managed files (or a folder that holds them) and whose destination file or folder is outside that set: a file moved into a .claude folder is not a settings file
  my ($a, $cw, $vars) = @_; my (@p, $end);
  for my $x (@{$a || []}) { if ($end || $x !~ /^-/) { push @p, $x; next } if ($x eq '--') { $end = 1; next } return 0 unless $x =~ /^-[fniv]+$/ }
  return 0 unless @p >= 2; my $d = pop @p;
  for my $sp (@p) { my @v = map { cfg_simple_subst($_, $cw) } cfg_subst($sp, $vars, $cw); return 0 if grep { /[\x60*?\[\]{}]|\$[\w{(]|^-/ } @v; for my $s (@v) { my $r = real_path(cfg_expand($s), $cw) // return 0; return 0 if cfg_inside($r) } }
  my @dv = map { cfg_simple_subst($_, $cw) } cfg_subst($d, $vars, $cw); return 0 unless @dv;
  for my $dv (@dv) {   # every value the destination can have must be outside the protected set
    return 0 if $dv =~ /[\$\x60*?\[\]{}]/;
    my $r = real_path(cfg_expand($dv), $cw) // return 0; return 0 if protected_target($r);
    for my $sp (@p) { my $bn = basename1($sp); return 0 if length $bn && protected_target("$r/$bn") }
  }
  return 1;
}
sub cfg_drop_subs {   # the word without its live $( ) and backtick spans (their bodies are judged as commands of their own); a $( ) inside single quotes is only text and stays
  my $e = shift; my ($o, $i, $n) = ('', 0, length $e);
  while ($i < $n) {
    my $c = substr($e, $i, 1);
    if ($c eq '$' && substr($e, $i + 1, 1) eq '(') { my $j = cfg_paren_end($e, $i + 1); if ($j < $n && $CFG_LIVE{substr($e, $i, $j - $i + 1)}) { $o .= ' '; $i = $j + 1; next } }
    if ($c eq "\x60") { my $j = cfg_bt_end($e, $i); if ($j < $n && $CFG_LIVE{substr($e, $i, $j - $i + 1)}) { $o .= ' '; $i = $j + 1; next } }
    $o .= $c; $i++;
  }
  return $o;
}
my %CFG_B;   # limits for one command's known-readers pass: characters lexed, code bodies followed, and work (words looked at and paths looked up), with the clock as a fail-safe only
sub cfg_with_vars {   # the text followed by the values of every variable it mentions, so a path that reaches the code through $NAME (eval "prog $P", python3 -c "open('$P')") is seen
  my ($t, $vars) = @_; return $t unless defined $t && $t =~ /\$/ && $vars && %$vars;
  my (%seen, @extra);
  while ($t =~ /\$(?:\{([A-Za-z_]\w*)[^}]*\}|([A-Za-z_]\w*))/g) { my $n = $1 // $2; next if $seen{$n}++; push @extra, @{$vars->{$n}} if $vars->{$n} }
  return @extra ? $t . ' ' . join(' ', @extra[0 .. ($#extra > 40 ? 40 : $#extra)]) : $t;
}
sub cfg_budget_start { %CFG_B = (chars => 1_500_000, subs => 400, work => 10_000, secs => 15, n => 0); $CFG_B{t_end} = Time::HiRes::time() + $CFG_B{secs} }
sub cfg_tick {   # one unit of work, a word looked at or a path looked up: past the work limit the pass stops, so a command gets the same answer on a busy machine as on an idle one; the clock is read every 64 units, a fail-safe for a slow disk, far above what the work limit takes
  return unless defined $CFG_B{work};   # outside the known-readers pass nothing is counted
  die "known-readers pass over its work limit: more than $CFG_B{work} words and paths to look at\n" if ++$CFG_B{n} > $CFG_B{work};
  die "known-readers pass over its time limit: more than $CFG_B{secs} seconds\n" if $CFG_B{n} % 64 == 0 && Time::HiRes::time() > $CFG_B{t_end};
}
my %CFG_BULK = map { $_ => 1 } qw(tar bsdtar gtar unzip ditto rsync patch);
sub cfg_bulk_dest {   # [why, folder] when a bulk copy or extract command puts its files in a folder that holds settings, the code-guard folder or a managed folder, or a folder above one (an archive or a copy of a folder could carry a settings file); folders it only reads from do not count
  my ($b, $a, $cw, $vars) = @_; my @a = @{$a || []}; my (@dest, $extract);
  my @pos = grep { !/^-/ } @a;
  if ($b =~ /^(?:tar|bsdtar|gtar)$/) {
    $extract = grep { /^--(?:extract|get)$/ || /^-[A-Za-z]*x[A-Za-z]*$/ } @a; $extract ||= (@a && $a[0] =~ /^[A-Za-z]*x[A-Za-z]*$/) ? 1 : 0;
    return undef unless $extract;
    return undef if grep { /^--to-stdout$/ || /^-?[A-Za-z]*O[A-Za-z]*$/ } @a[0 .. ($#a < 1 ? $#a : 1)];   # extracted to the screen, not to files
    for (my $k = 0; $k < @a; $k++) { if ($a[$k] eq '-C' || $a[$k] eq '--directory') { push @dest, $a[++$k] // '' } elsif ($a[$k] =~ /^--directory=(.*)$/s || $a[$k] =~ /^-C(.+)$/s) { push @dest, $1 } }
    push @dest, '.' unless @dest;
  }
  elsif ($b eq 'unzip') { return undef if grep { /^-[a-zA-Z]*[ltpvz]/ } @a; for (my $k = 0; $k < @a; $k++) { if ($a[$k] eq '-d') { push @dest, $a[++$k] // '' } elsif ($a[$k] =~ /^-d(.+)$/s) { push @dest, $1 } } push @dest, '.' unless @dest }
  elsif ($b eq 'ditto') { return undef unless @pos >= 2; push @dest, $pos[-1] }
  elsif ($b eq 'rsync') { return undef if grep { /^-[a-zA-Z]*n|^--dry-run$/ } @a; return undef unless @pos >= 2; push @dest, $pos[-1] }
  elsif ($b eq 'patch') { return undef if grep { /^--dry-run$|^-C$|^--check$/ } @a; for (my $k = 0; $k < @a; $k++) { if ($a[$k] eq '-d' || $a[$k] eq '--directory') { push @dest, $a[++$k] // '' } elsif ($a[$k] =~ /^-d(.+)$/s || $a[$k] =~ /^--directory=(.*)$/s) { push @dest, $1 } } push @dest, '.' unless @dest }
  for my $d (@dest) {   # every value the word can have: a default word, the environment's value, a value set on the line
    for my $q (cfg_subst($d, $vars || {}, $cw)) { my $e = cfg_expand($q); next if $e =~ /[\$\x60]/; my $r = real_path($e, $cw) // next; my $why = cfg_inside_root($r) or next; return [$why, $r] }
  }
  return undef;
}
sub cfg_hookfree_text {   # a command that mentions claude together with a way to start it without these hooks: a wrapper program, a terminal multiplexer or inline code around it
  my $t = shift // ''; return undef unless $t =~ /(?<![\w.-])claude(?:-code)?(?:\.exe|\.cmd|\.ps1)?(?![\w.\/\\-])|\/claude\/versions\/[^\/\s'";&|]+(?![^\s'";&|])/i;   # claude by name or by a path to it (not a folder named claude)
  return $1 if $t =~ /(?<![\w-])(--bare|--safe-mode)(?![\w-])/;
  return 'with CLAUDE_CONFIG_DIR set' if $t =~ /CLAUDE_CONFIG_DIR/;
  return "with $1 set" if $t =~ $CFG_HFSET;
  return "with $1 changed" if $t =~ $CFG_HFSETALL;   # set in the text: a prefix of claude there, an assignment or export earlier in it, PowerShell's $env:
  for my $s (cfg_unescape_views($t)) { return "with $1" if $s =~ /(disableAllHooks|allowManagedHooksOnly)/ }
  if ($t =~ /--settings/) { for my $s (cfg_unescape_views($t)) { return "--settings with $1 in its env" if $s =~ $CFG_HFENVKEY } }
  return '--setting-sources without user' if $t =~ /--setting-sources(?:=|\s+)(?![^\s]*user)/;
  return undef;
}
sub cfg_opaque {   # [why, what, 'opaque', who] for each command that names a protected path and is not a known reader, and for each redirect that writes to one; the writer rules in cfg_hits are not touched
  my ($cmd, $cwd, $depth, $pvars) = @_; $depth //= 0; return () unless defined $cmd && length $cmd;
  cfg_budget_start() if !$depth || !%CFG_B;
  die "known-readers pass over its size limit\n" if ($CFG_B{chars} -= length $cmd) < 0 || --$CFG_B{subs} < 0;
  if ($depth > 4) { cfg_cap('inline code nested more than 4 deep', 1); return cfg_text_pair($cmd) ? (['inline code nested too deep to inspect, which mentions .claude and settings', 'nested commands', 'opaque', 'nested shell code']) : () }
  my $cmds = cfg_lex($cmd); my (@hits, %seen, $taint, %shadow); my %vars = $pvars ? (map { $_ => [@{$pvars->{$_}}] } keys %$pvars) : ();
  $taint = 1 if $CFG_INH{taint} || $cmd =~ $CFG_DANGER_TEXT; %shadow = %{$CFG_INH{shadow} || {}};
  while ($cmd =~ /(?:^|[\s;&|(){}'"\x60])(?:function\s+)?([A-Za-z_][\w.:-]*)\s*\(\s*\)/g) { $shadow{$1} = 1 }   # a function or alias defined on the line can stand in for a reader
  while ($cmd =~ /(?:^|[\s;&|(){}'"\x60])(?:function|alias)\s+(?:-\w+\s+)*([A-Za-z_][\w.:-]*)/g) { $shadow{$1} = 1 }
  while ($cmd =~ /\b(?:functions|aliases|commands)\[([\w.:-]+)\]\s*=|\bhash\s+(?:-\w+\s+)*([\w.:-]+)=/g) { $shadow{$1 // $2} = 1 }
  for my $c (@$cmds) {   # what the line assigns (for $NAME in later words), and environment that can change what a reader runs
    my @w = @{$c->{w}}; shift @w while @w && ($CFG_KEYWORD{$w[0]} || $w[0] =~ /^(?:export|local|declare|readonly|typeset)$/); shift @w while @w && $w[0] =~ /^-/;
    if (@w >= 3 && $w[0] eq 'for' && $w[2] eq 'in') { for my $v (@w[3 .. $#w]) { push @{$vars{$w[1]}}, $v unless $seen{"$w[1]\0$v"}++ } next }
    $taint = 1 if @w > 1 && ($w[0] eq 'source' || $w[0] eq '.');   # a sourced file can define functions and environment
    $taint = 1 if @w > 1 && $w[0] eq 'eval' && join(' ', @w[1 .. $#w]) =~ /\$[\w{(@*#?!\$-]|\x60/ && join(' ', @w[1 .. $#w]) !~ m{^\$\(\s*(?:\S*/)?(?:ssh-agent|brew|pyenv|rbenv|nodenv|fnm|direnv|mise|asdf|starship|zoxide|opam|conda|thefuck)\b[^()\x60;&|]*\)$};   # eval of text the line builds (the output of the well-known environment setups is not)
    my ($cmdw) = grep { !/^[A-Za-z_]\w*\+?=/ } @w;
    for my $x (@w) { last unless $x =~ /^([A-Za-z_]\w*)\+?=(.*)$/s; my ($n, $v) = ($1, $2); $v =~ s/\$\{?\Q$n\E\b\}?//g; $taint = 1 if $n =~ $CFG_DANGER_ENV && !cfg_env_ok($n, $v) && !($n eq 'IFS' && defined $cmdw && $cmdw =~ /^(?:read|mapfile|readarray)$/); push @{$vars{$n}}, $v unless $seen{"$n\0$v"}++ }
  }
  my (@info, %info_of, %assign_of);   # each simple command as the rules see it
  for my $c (@$cmds) {
    my @w = @{$c->{w}}; my (@envn, @envv);
    while (@w && ($w[0] =~ /^([A-Za-z_]\w*)\+?=(.*)$/s || $CFG_KEYWORD{$w[0]})) { if ($w[0] =~ /^([A-Za-z_]\w*)\+?=(.*)$/s) { push @envn, $1; push @envv, $2 } shift @w }
    my $i = {c => $c, envn => \@envn, envv => \@envv, empty => 1, b => ''}; $info_of{"$c"} = $i; push @info, $i;
    if (@w >= 3 && $w[0] eq 'for' && $w[2] eq 'in') { $assign_of{"$c"} = [$w[1]] }   # for NAME in $(...): the loop variable carries what the substitution prints
    next if @w && $w[0] =~ /^(?:for|select|case|function)$/;
    if (@w) { my @orig = @w; my ($w2, $en2, $ev2, $wr) = cfg_unwrap(@w); @w = @$w2; push @envn, @$en2; push @envv, @$ev2; if ($wr) { $i->{wrapper} = $wr; my $nd = @orig - @w; $i->{wdrop} = [@orig[0 .. $nd - 1]] if $nd > 0 } }
    if (!@w) { $assign_of{"$c"} = [@envn] if @envn; next }
    if ($w[0] =~ /^\$/) { my @sv = cfg_subst($w[0], \%vars, $cwd); my ($bad) = grep { my $bb = basename1($_); !($CFG_READER{$bb} || $bb eq 'git' || $CFG_PLAIN{$bb}) } @sv; $w[0] = defined $bad ? $bad : $sv[0] }   # a program name that can be several things is judged by the one that is not a reader
    my $hw = $w[0]; my $b = basename1($hw); my @a = @w[1 .. $#w];
    @$i{qw(empty w a hw b)} = (0, \@w, \@a, $hw, $b);
    if ($b =~ /^(?:export|local|declare|readonly|typeset)$/) { my @n = (@envn, map { /^([A-Za-z_]\w*)\+?=/ ? $1 : () } @a); $assign_of{"$c"} = \@n if @n }
    if ($b eq 'cd' || $b eq 'pushd' || $b eq 'popd') { $i->{cd} = 1 }
    else {
      $i->{reader} = (!$taint && !$shadow{$b} && cfg_reader_ok($hw, $b, \@a, \@envn, \@envv)) ? 1 : 0;   # a wrapper (env, nohup, timeout, sudo, xargs, ...) was peeled off: the program it runs is what is judged
      $i->{plain} = (!$shadow{$b} && $CFG_PLAIN{$b} && $hw !~ m{/}) ? 1 : 0;
      $i->{se} = (($i->{wrapper} // '') =~ /\bxargs\b/ && !$i->{reader}) ? 1 : cfg_stdin_exec($b, \@a, $c);   # xargs hands what it reads to the program it runs
      if (!@envn && !$taint && !$shadow{$b} && !length($c->{here} // '') && !length($c->{hs} // '') && !@{$c->{in} || []}) {   # sh -c 'text' and eval 'text': the text is judged as commands of its own
        my ($itxt, $iextra) = cfg_inline($b, \@a);
        if (defined $itxt) { $i->{inline} = $itxt; $i->{iextra} = $iextra; $i->{reader} = 0; $i->{plain} = 1; $i->{se} = 0 }
      }
      if (!defined $i->{inline} && !$shadow{$b} && (my $fx = cfg_foreign($c, \@w))) {   # pwsh and powershell run PowerShell text, not sh: a plain read of it is a known reader; anything else is judged by its words below (cfg_ps_floor)
        if (defined $fx->[1] && !$fx->[2] && !@envn && !$taint && ($i->{wrapper} // '') !~ /\bxargs\b/ && ($fx->[0] eq 'cmd' ? (!$fx->[5] && !(grep { $_->{cd} } @info) && $cmd !~ /(?<![\w\$])(?:USERPROFILE|HOMEDRIVE|HOMEPATH|HOME|PATHEXT|ComSpec|NoDefaultCurrentDirectoryInExePath)\+?=/i && cmd_reads_only($fx->[1], $cwd)) : ($cmd !~ /psmodulepath/i && ps_reads_only($fx->[1])))) { $i->{reader} = 1; $i->{se} = 0 }   # xargs adds words to the text; cmd (W7): not /K, no folder change before it, nothing on the line that sets the home folder or how cmd finds a program
        else { $i->{foreign} = $fx; $i->{reader} = 0; $i->{se} = 1 if $fx->[5] }
      }
    }
  }
  my @se = map { $_->{b} } grep { $_->{se} } @info;
  # the folder each command runs in: cd, pushd and popd followed in order; a ( ) group or a substitution has a folder of its own
  { my ($main, %scw, @dst) = ($cwd); $vars{PWD} = [$cwd] if defined $cwd && !$vars{PWD};
    for my $i (@info) {
      my $c = $i->{c}; my $sk = ($c->{outer} ? "$c->{outer}" : '') . '|' . ($c->{grp} // 0); my $scoped = $sk ne '|0';
      my $here = $scoped ? ($scw{$sk} //= $main) : $main; $i->{cw} = $here;
      next unless $i->{cd};
      my $new = cfg_cd($i->{b}, $i->{a}, $here, \%vars, \@dst);
      if (defined $new) { $vars{OLDPWD} = [$here]; $vars{PWD} = [$new] } else { $new = $here; my $txt = join(' ', @{$i->{a}}); $CFG_UNKCWD = 1 if !cfg_innocent($txt) || length($ENV{CDPATH} // '') || $vars{CDPATH} }
      if ($scoped) { $scw{$sk} = $new } else { $main = $new }
    }
  }
  for my $i (@info) {   # sh -c 'text' and eval 'text': judged now, so the commands after it know whether it runs a program that reads their output
    next unless defined $i->{inline}; $CFG_LASTNR = 0;
    { local $CFG_INH{taint} = $taint; local $CFG_INH{shadow} = {%shadow}; $i->{inline_hits} = [cfg_opaque($i->{inline}, $i->{cw}, $depth + 1, \%vars)] }
    $i->{inline_nr} = $CFG_LASTNR;
  }
  if (grep { !$_->{empty} && $_->{b} =~ /^(?:read|mapfile|readarray)$/ } @info) {   # read NAME in a loop fed by a reader: NAME carries the paths that reader printed
    my @feed;
    for my $i (@info) {
      next if $i->{empty} || $i->{cd} || !($i->{reader} || $i->{plain});
      for my $x (@{$i->{w}}, @{$i->{c}{in}}) { my $n = cfg_names_word($x, $i->{cw}, \%vars, 0, !$i->{c}{gl}{$x}); if ($n) { push @feed, $n->[1]; push @feed, '*' if $n->[0] =~ /folder/; last } }
    }
    if (@feed) { for my $i (@info) { next if $i->{empty} || $i->{b} !~ /^(?:read|mapfile|readarray)$/; my @nm = grep { /^[A-Za-z_]\w*$/ } grep { !/^-/ } @{$i->{a}}; @nm = ('REPLY') unless @nm; push @{$vars{$_}}, @feed for @nm } }
  }
  my ($first, $prev, %staged);
  { my $k = 0; $_->{pos} = $k++ for @info }
  my ($nr) = grep { !$_->{empty} && !$_->{cd} && !$_->{reader} && !$_->{plain} } @info; my $has_nr = ($nr || grep { $_->{inline_nr} } @info) ? 1 : 0;   # a command that is neither a known reader nor a plain builtin
  $CFG_FLAG{nr} //= $nr->{b} if $nr;
  my $PROSE = qr/^(?:-[a-zA-Z]*m|--message|-b|--body|-t|--title|--notes?|--description|-f|-F|--field|--raw-field)$/;
  my $stg = sub { my ($x, $cwx) = @_; my $e = cfg_expand($x); return undef if $e =~ /[\$\x60*?\[{]/ || !length $e; return fc(cfg_norm($e, $cwx)) };
  for my $i (@info) {
    my $c = $i->{c}; my $b = $i->{b}; my $cw = $i->{cw}; local $CFG_NOFINAL = ($b eq 'rm' || $b eq 'unlink') ? 1 : 0;
    if ($prev && !$prev->{empty} && @{$prev->{w} || []}) { $vars{_} = [$prev->{w}[-1]] }   # $_ is the last word of the command before
    $prev = $i;
    for my $sb (@{$c->{subs}}) { push @hits, cfg_opaque($sb, $cw, $depth + 1) }   # command substitution inside an unquoted here-document: judged on its own
    for my $t (@{$c->{r}}, @{$c->{rw}}) {   # a redirect that writes: whatever the command is
      if (!length $t) {   # a redirect whose target is the empty word: what it writes can't be told, so the command's words are judged as targets
        for my $w (@{$c->{w}}) { my $n = cfg_names_word($w, $cw, \%vars, 1, !$c->{gl}{$w}) or next; push @hits, [$n->[0], $n->[1], 'opaque', length $b ? "$b, with a redirect whose target can't be read" : "a redirect whose target can't be read"]; last }
        next;
      }
      my $n = cfg_names_word($t, $cw, \%vars, 1, !$c->{gl}{$t}) or next;
      push @hits, [$n->[0], $n->[1], 'opaque', length $b ? "$b, with a redirect that writes to it" : 'a redirect that writes to it'];
    }
    if ($b =~ /^g?ln\z/ && !$i->{empty}) {   # a symbolic link made on this line: its relative target is read from the folder the link is in, as the system reads it, so a target there that is protected (or the folder that holds a settings file) is named by the line; later words that go through the link are followed
      my (@p, $sym, $tdir, $rel, $notdir, $nodrf, $end); my @aa = @{$i->{a}};
      for (my $k = 0; $k < @aa; $k++) {   # the operands, and the options that make the link symbolic, change where it goes or how its target is read (GNU and BSD; a long option may be cut short)
        my $x = $aa[$k];
        if ($end || $x !~ /^-./) { push @p, $x; next }
        if ($x eq '--') { $end = 1; next }
        if ($x =~ /^--([^=]*)(=.*)?\z/s) {
          my ($nm, $hv) = ($1, $2); my @f = grep { index($_, $nm) == 0 } qw(backup directory force interactive logical no-dereference no-target-directory physical relative suffix symbolic target-directory verbose);
          my $f = @f == 1 ? $f[0] : ((grep { $_ eq $nm } @f)[0] // '');
          if ($f eq 'target-directory') { $tdir = defined $hv ? substr($hv, 1) : $aa[++$k] } elsif ($f eq 'suffix' && !defined $hv) { $k++ }
          $sym = 1 if $f eq 'symbolic'; $rel = 1 if $f eq 'relative'; $notdir = 1 if $f eq 'no-target-directory'; $nodrf = 1 if $f eq 'no-dereference'; next;
        }
        my @l = split //, substr($x, 1);
        while (@l) { my $o = shift @l; if ($o eq 't' || $o eq 'S') { my $v = @l ? join('', @l) : $aa[++$k]; $tdir = $v if $o eq 't'; last } $sym = 1 if $o eq 's'; $rel = 1 if $o eq 'r'; $notdir = 1 if $o eq 'T'; $nodrf = 1 if $o eq 'n' || $o eq 'h' }
      }
      my $bn = sub { basename1(cg_path_walk($_[0]) // $_[0]) };   # on windows \ separates too
      my @pairs = !$sym ? () : defined $tdir ? (map { [$_, "$tdir/" . $bn->($_), $tdir] } @p)   # [target, link, the folder the link is in; undef: LINK, or LINK/NAME when LINK is a folder]
                : @p == 1 ? ([$p[0], $bn->($p[0]), '.'])
                : @p == 2 ? ([$p[0], $p[1], undef])
                : (map { [$_, "$p[-1]/" . $bn->($_), $p[-1]] } @p[0 .. $#p - 1]);
      for my $pr (@pairs) {
        my ($tg, $lk, $ld) = @$pr; my $te = cfg_expand($tg); my $le = cfg_expand($lk); next unless length $te;
        if ($le =~ /[\$\x60*?\[{]/) {   # the link's folder can't be read: a relative target is matched as if read from any folder
          next if length(cg_path_root($te) // '') || $rel || $te =~ /[\$\x60*?\[{]/;
          my @k; for (grep { $_ ne '' && $_ ne '.' } split m{/+}, cg_path_walk($te) // $te) { if ($_ eq '..') { pop @k } else { push @k, $_ } }
          next unless @k; my ($re) = cfg_glob_re("\x01/" . join('/', @k), 1); my $qr = defined $re ? eval { qr/$re/i } : undef; my ($an) = $qr ? grep { $_ =~ $qr } cfg_anchors() : ();
          my $why = defined $an ? (protected_target($an) // cfg_parent($an)) : undef;
          push @hits, [$why, "$te, the target of a symbolic link made in a folder the guard can't read", 'opaque', 'ln'] if $why;
          next;
        }
        my $lr = real_path($le, $cw, 1) // next; my @fold;   # the link's own path: a last part that is a link is not followed
        if (defined $ld) { my $f = real_path(cfg_expand($ld), $cw); @fold = defined $f ? ($f) : () }
        else {
          my $lrt = cg_path_root($lr) // ''; my $up = substr($lr, length $lrt) =~ m{\A(.*)/[^/]*\z}s ? $lrt . $1 : (length $lrt ? $lrt : '/'); my $lb = $lr; utf8::encode($lb);   # the folder LINK is in (a root keeps its /)
          if (!$notdir && -d $lb && !($nodrf && -l $lb)) { my $d2 = real_path($le, $cw) // $lr; @fold = ($d2); $lr = ($d2 =~ m{/\z} ? $d2 : "$d2/") . $bn->($te) }   # LINK is a folder: the link is made in it
          else { @fold = ($up, ($notdir ? () : ($lr))) }   # LINK is the link; a folder made under that name earlier on the line would hold it instead, so both are read
        }
        my $abs = (length(cg_path_root($te) // '') || $rel || !@fold) ? 1 : 0; my $tabs;   # --relative reads the target from the working folder
        if ($te =~ /[\$\x60*?\[{]/) {
          my $u = cfg_unres($te); my ($re) = cfg_glob_re(cfg_norm($u, $abs ? $cw : $fold[0]), 1); my $qr = defined $re ? eval { qr/$re/i } : undef; ($tabs) = $qr ? grep { $_ =~ $qr } cfg_anchors() : ();
          if (defined $tabs && !$abs) { my $why = protected_target($tabs) // cfg_parent($tabs); push @hits, [$why, "$te, the target of a symbolic link made in $fold[0], which can be $tabs", 'opaque', 'ln'] if $why }
        }
        elsif ($abs) { $tabs = real_path($te, $cw) }
        else {
          $tabs = $te;   # kept relative: real_path reads it from the folder the link is in when a later word goes through it
          for my $f (@fold) { my $r = real_path($te, $f) // next; my $why = protected_target($r) // cfg_parent($r); if ($why) { push @hits, [$why, "$r, the target of a symbolic link made in $f", 'opaque', 'ln']; last } }
        }
        if (defined $tabs) { $CFG_LINKS{cg_path_key($lr)} = $tabs; %CFG_RPC = () }
      }
    }
    next if $i->{cd} || $i->{empty};
    if (defined $i->{inline}) {   # the text is judged with the variables and the folder of this line; operands left after it are positional parameters
      push @hits, @{$i->{inline_hits} || []};
      for my $x (@{$i->{iextra}}) { my $n = cfg_names_word($x, $cw, \%vars, 0, !$c->{gl}{$x}); if ($n) { push @hits, [$n->[0], $n->[1], 'opaque', $b]; last } }
    }
    if (my $fx = $i->{foreign}) {   # PowerShell text that is not a plain read: its words, their spelling made plain, judged as paths in the folder it starts in; when the text is not known in full (read from standard input or a file, or built by the shell) the whole line is judged so
      my ($fcw, $unk) = ($cw, 0);
      if (defined $fx->[3]) { my $e = cfg_expand($fx->[3]); my $r = $e =~ /[\$\x60*?\[{]/ ? undef : real_path($e, $cw); if (defined $r) { $fcw = $r } else { $unk = 1 } }   # -WorkingDirectory
      my $txt = (defined $fx->[1] && !$fx->[2] && ($i->{wrapper} // '') !~ /\bxargs\b/) ? join("\n", $fx->[1], $fx->[4] // ()) : join("\n", $cmd, grep { defined } $c->{here}, $c->{hs});
      my $fh = cfg_ps_floor($txt, $fcw, $fx->[0], $unk);
      if ($fh) { push @hits, [$fh->[0], $fh->[1], $fh->[2] // 'opaque', $i->{wrapper} ? "$i->{wrapper} $b" : $b]; next }
    }
    if ($i->{wrapper}) { for my $x (@{$i->{wdrop} || []}) { next if $x =~ /^[A-Za-z_]\w*\+?=/; my $n = cfg_names_word($x, $cw, \%vars, 0, !$c->{gl}{$x}); if ($n) { push @hits, [$n->[0], $n->[1], 'opaque', $i->{wrapper}]; last } } }   # an operand of the wrapper itself (script FILE cmd, env -C DIR cmd) is not an operand of the program it runs
    my $ro = ($i->{reader} || $i->{plain}) ? 1 : 0; my $ftext = 0;
    my @w = @{$i->{w}}; my $named;
    my $msgfeed = ($b eq 'gh' || ($b eq 'git' && grep { /^(?:commit|tag|merge|notes|revert)$/ } @{$i->{a}}[0 .. ($#{$i->{a}} > 5 ? 5 : $#{$i->{a}})])) ? 1 : 0;   # a here-document that feeds a commit message or a pull request body is text
    my $heredata = (($i->{reader} || $b eq 'tee' || $b eq 'sponge' || $msgfeed) && !@se && !$c->{psub}) ? 1 : 0;
    if ($heredata && $c->{pipe} && $has_nr && !$msgfeed) {   # a here-document piped on: the program that reads it can use the path it names
      for my $t ($c->{here}, $c->{hs}) { next unless defined $t && length $t; my $hn = cfg_text_names(cfg_with_vars($t, \%vars), $cw, \%vars, 0) or next;
        my ($later) = grep { $_->{pos} > $i->{pos} && !$_->{empty} && !$_->{cd} && ($_->{inline_nr} || (!$_->{reader} && !$_->{plain})) && ($_->{b} !~ /^(?:tee|sponge)$/ || ($_->{wrapper} // '') =~ /\bxargs\b/) } @info;
        push @hits, [$hn->[0], $hn->[1], 'opaque', $later->{b}] if $later; last }
    }
    my $prose = ($b eq 'git' || $b eq 'gh') ? 1 : 0;   # the text of -m, --message, --body and --title is not an operand
    my @opw = $prose ? (map { $w[$_] } grep { !($w[$_] =~ /^--(?:message|body|title|notes?|description)=/ || ($_ && $w[$_ - 1] =~ $PROSE) || ($b eq 'gh' && ($w[1] // '') eq 'api' && $_ >= 2 && $w[$_] =~ m{^(?:repos|orgs|users|user|search|gists|teams|installation|app|enterprises)(?:/|$)})) } 0 .. $#w) : @w;   # the text of -m and --body, and the endpoint of gh api, are not operands
    # a file written earlier on this line whose text names a protected path, run by an interpreter, a shell, source or crontab, or directly
    my $isexec = ($CFG_SHELLS{$b} || $CFG_INTERP{($b =~ s/^(python)[\d.]*$/$1/r)} || $b =~ /^(?:source|\.|crontab|at|batch|launchctl|osascript|parallel)$/) ? 1 : 0;
    if (%staged && !$ro) { for my $k (0 .. $#w) { next unless $k == 0 || $isexec; my $p = $stg->($w[$k], $cw); if (defined $p && $staged{$p}) { $named = [$staged{$p}[0], $staged{$p}[1]]; last } } }
    if (!$named) { for my $x (@opw, @{$i->{envv}}, @{$c->{in}}, @{$c->{rw}}) { $named = cfg_names_word($x, $cw, \%vars, 0, $c->{gl}{$x} ? 0 : 1); last if $named } }
    if (!$named && $i->{plain} && $b =~ /^(?:export|declare|typeset|readonly)$/) {   # export NAME: the value the line gave NAME goes to every later program
      for my $x (@{$i->{a}}) { next if $x =~ /^-/; (my $nm = $x) =~ s/=.*//s; for my $v (@{$vars{$nm} || []}) { $named = cfg_names_word($v, $cw, \%vars); last if $named } last if $named }
    }
    if (!$named && !$ro && $CFG_BULK{$b}) { my $bd = cfg_bulk_dest($b, $i->{a}, $cw, \%vars); $named = $bd if $bd }
    if (!$named && !$ro && $b eq 'find') { for my $x (@{$i->{a}}) { last if $x =~ /^[-!(]/; for my $q (cfg_subst($x, \%vars, $cw)) { my $e = cfg_expand($q); next if $e =~ /[\$\x60*?\[{]/; my $r = real_path($e, $cw) // next; my $why = cfg_inside_root($r) or next; $named = [$why, $r]; last } last if $named } }
    if (!$named && !$heredata) {
      $ftext = 1;   # from here on the names come from text (a program, a body), not from a file the command reads
      for my $t (cfg_code_args($b, \@{$i->{a}})) {
        $named = cfg_text_names(cfg_with_vars($t, \%vars), $cw, \%vars, 1); last if $named;
        if ($t =~ /\b(?:exec|eval)\s*\(/ && $t =~ /b(?:64|32|85)decode|a85decode|decompress|unhexlify|fromhex|marshal\.loads|codecs\.decode/) { $named = ['a program that is decoded as it runs (the guard cannot read it)', 'a decoded program']; last }
      }
      for my $t ($c->{here}, $c->{hs}) { last if $named; $named = cfg_text_names(cfg_with_vars($t, \%vars), $cw, \%vars, 1) if defined $t && length $t }
      for my $k (0 .. $#w) { my $x = $w[$k]; last if $named; next if $prose && ($x =~ /^--(?:message|body|title|notes?|description)=/ || ($k && $w[$k - 1] =~ $PROSE)); next if $b =~ /^g?sed$/ && cfg_sed_safe($x); $named = cfg_text_names(cfg_with_vars(length($x) > 4000 ? $x : cfg_drop_subs($x), \%vars), $cw, \%vars, 0) if length($x) > 7 && $x =~ /[\s'"\x60;,()<>|&=:{}\[\]\\]/ }
      for my $x (@{$i->{envv}}) { last if $named; $named = cfg_text_names($x, $cw, \%vars, 0) if length($x) > 7 && $x =~ /[\s'"\x60;,()<>|&=:{}\[\]\\]/ }
    }
    if (!$named && !$ro && !$heredata) {   # a program run in a folder that holds settings, or in the code-guard folder, can change them without naming them
      my $rcw = real_path($cw, '/'); my $cp = defined $rcw ? (protected_target("$rcw/x") // cfg_parent($rcw)) : undef;
      $named = [$cp, $rcw] if $cp;
    }
    # a file this command writes (a redirect, tee) whose text names a protected path or mentions .claude together with settings: later commands that run it are changes
    { my @tg = (@{$c->{r}}, @{$c->{rw}}); push @tg, grep { !/^-/ } @{$i->{a}} if $b eq 'tee' || $b eq 'sponge';
      if (@tg) { my $txt = join("\n", map { defined $_ ? $_ : () } $c->{here}, $c->{hs}, ($b =~ /^(?:echo|printf)$/ ? @{$i->{a}} : ()));
        my $sn = length $txt ? cfg_text_names($txt, $cw, \%vars, 1) : undef;
        if ($sn) { for my $t (@tg) { my $p = $stg->($t, $cw); $staged{$p} = $sn if defined $p } } } }
    next unless $named;
    $first //= $named;
    if ($ro) {
      my $flow = ($c->{outer} && (!$CFG_CONTENT{$b} || $ftext)) ? 1 : 0;   # a reader that prints a file's text does not hand its path on, but text it was given (a here-document) can be a program
      if ($flow) {   # what this substitution prints becomes arguments of the command it sits in
        my ($o, $n) = ($c->{outer}, 0);
        while ($o && $n++ < 8) {
          my $oi = $info_of{"$o"} or last;
          if ($assign_of{"$o"}) { push @{$vars{$_}}, $named->[1] for @{$assign_of{"$o"}}; last }
          last if $oi->{empty};
          if (!$oi->{reader} && !$oi->{plain} && !$oi->{cd}) { push @hits, [$named->[0], $named->[1], 'opaque', $oi->{b}]; last }
          last if $oi->{cd};
          $o = $oi->{c}{outer};
        }
      }
      if ($i->{plain} && $has_nr) {   # export P=path, set -- path, printf -v, read <<<, echo path | prog: a later non-reader on the line receives the path through the environment, the positional parameters, a variable or a pipe
        my $printer = ($b eq 'echo' || ($b eq 'printf' && !grep { /^-v/ } @{$i->{a}})) ? 1 : 0;   # echo and printf only print: they matter when piped, and for a file or guard path, not for a mention of the folder
        if (!$printer || ($c->{pipe} && $named->[0] !~ /^(?:the folder that holds your user settings|a \.claude folder under )/)) {
          my ($later) = grep { $_->{pos} > $i->{pos} && !$_->{empty} && !$_->{cd} && ($_->{inline_nr} || (!$_->{reader} && !$_->{plain})) && ($_->{b} !~ /^(?:tee|sponge)$/ || ($_->{wrapper} // '') =~ /\bxargs\b/) } @info;
          push @hits, [$named->[0], $named->[1], 'opaque', $later->{b}] if $later;
        }
      }
      next;
    }
    next if $b =~ /^(?:cp|rsync|ditto|zip|tar|bsdtar|gtar)$/ && !@{$i->{envn}} && !$taint && cfg_cp_reads(\@{$i->{a}}, $cw, \%vars, $b);
    next if $b eq 'mv' && !@{$i->{envn}} && !$taint && cfg_mv_ok(\@{$i->{a}}, $cw, \%vars);
    push @hits, [$named->[0], $named->[1], 'opaque', $i->{wrapper} ? "$i->{wrapper} $b" : $b];
  }
  if (!@hits && $first && @se) { push @hits, [$first->[0], $first->[1], 'opaque', join(' and ', uniq(@se)) . ', which takes its input from this line,'] }
  if (!@hits) {   # a program that is decoded as it runs (base64 -d | sh) cannot be read: shells and interpreters that take their program from a decoder in the same pipeline
    my $isdec = sub { my $x = shift; return 0 if $x->{empty}; my @xa = @{$x->{a} || []};
      return ($x->{b} =~ /^(?:base64|basenc)$/ && grep { /^(?:-d|-D|--decode|--base64|-[a-zA-Z]*d)$/ } @xa) || ($x->{b} eq 'xxd' && grep { /^-[a-zA-Z]*r/ } @xa) || ($x->{b} eq 'openssl' && grep { /^(?:-d|base64|-base64|enc)$/ } @xa) || $x->{b} =~ /^(?:gunzip|zcat|gzcat|bzcat|xzcat|unxz|bunzip2|uudecode)$/ ? 1 : 0 };
    my ($d) = grep { $isdec->($_) && $_->{c}{pipe} } @info;
    if ($d) { my ($sh) = grep { $_->{pos} > $d->{pos} && $_->{se} && ($CFG_SHELLS{$_->{b}} || $CFG_INTERP{($_->{b} =~ s/^(python)[\d.]*$/$1/r)}) } @info; push @hits, ['a program that is decoded as it runs (the guard cannot read it)', 'a decoded program', 'opaque', "$sh->{b}, which runs a decoded program,"] if $sh }
  }
  $CFG_LASTNR = $has_nr ? 1 : 0;
  return @hits;
}
my %MCP_CMD_KEY = map { $_ => 1 } qw(command cmd commands script shell shellcommand commandline bash sh zsh);   # tool_input keys (lower case, without _ and -) that hold a shell command
my %MCP_CODE_KEY = map { $_ => 1 } qw(code sourcecode program snippet);   # ... that hold program code
my %MCP_ARGS_KEY = map { $_ => 1 } qw(args arguments argv);   # ... the argument list of the command beside it
my %MCP_CWD_KEY = map { $_ => 1 } qw(cwd workdir workingdirectory dir directory);   # ... the folder the command beside it runs in
my %MCP_TEXT_KEY = map { $_ => 1 } qw(content contents text body message data description title query prompt comment comments note notes pattern regex search replace oldstring newstring oldtext newtext summary reason subject);   # ... that hold text, not a path
sub mcp_config_gate {   # D2 for MCP tools (any server): a one-line string in tool_input that names a settings file, the code-guard folder or the .claude folder that holds settings is judged as a program that isn't a known reader would be in Bash; for a tool whose name says it writes, moves or deletes, as Write's file_path (a file code-guard reads in a projects folder counts too, and for a move or delete a folder that holds one); a command in it (with its argument list) is judged as Bash's command, and code in it as python3 -c's. Text fields (content, body, the old and new strings of an edit ...) are not read as paths. A hit goes to config_gate; so does a call that goes past the walk's limits (more than 10 levels or 5000 values) when its input mentions .claude, code-guard or settings anywhere. Not seen: other key names for commands or code, a file name and its folder given apart, programs the call runs from a file
  my $in = shift; my $tool = $in->{tool_name} // ''; my $ti = tin($in);
  my $cwd = $in->{cwd}; $cwd = '/' unless defined $cwd && !ref $cwd && length $cwd;
  my $wr = $tool =~ /write|edit|creat|move|renam|delet|remov|unlink|trash|append|put|save|copy|upload|patch|replac|truncat|touch|mkdir/i ? 1 : 0;
  my $mv = $tool =~ /move|renam|delet|remov|unlink|trash|rmdir/i ? 1 : 0;
  my $io = $tool =~ /process|terminal|shell|repl|interact|session|console|kernel|stdin/i ? 1 : 0;   # a tool that types its input into a running program
  my (@str, @cmd, @code); my ($n, $cut) = (0, 0);
  my $walk; $walk = sub {
    my ($v, $k, $d, $cw) = @_; if ($d > 10 || ++$n > 5000) { $cut = 1; return }   # a limit: what is left unread is judged after the walk
    if (ref $v eq 'HASH') {
      my %kn; for my $kk (keys %$v) { (my $x = lc $kk) =~ s/[_-]//g; $kn{$kk} = $x }
      my ($ck) = grep { $MCP_CWD_KEY{$kn{$_}} && defined $v->{$_} && !ref $v->{$_} && length $v->{$_} } sort keys %$v;
      my $hcw = defined $ck ? (real_path(cfg_expand($v->{$ck}), $cw) // $cw) : $cw;
      my ($cmk) = grep { $MCP_CMD_KEY{$kn{$_}} && defined $v->{$_} && !ref $v->{$_} } sort keys %$v;
      my ($ak) = defined $cmk ? grep { $MCP_ARGS_KEY{$kn{$_}} && ref $v->{$_} eq 'ARRAY' } sort keys %$v : ();
      for my $kk (sort keys %$v) {
        next if defined $ak && $kk eq $ak;   # judged with the command it goes to
        next if defined $cmk && defined $ck && $kk eq $ck;   # the folder the command runs in: its words are judged there
        if (defined $cmk && $kk eq $cmk) { push @cmd, [join(' ', $v->{$kk}, (defined $ak ? (map { shq(defined $_ && !ref $_ ? "$_" : '') } @{$v->{$ak}}) : ())), $hcw]; next }
        $walk->($v->{$kk}, $kn{$kk}, $d + 1, $hcw);
      }
      return;
    }
    if (ref $v eq 'ARRAY') { $walk->($_, $k, $d + 1, $cw) for @$v; return }
    return if ref $v || !defined $v || !length $v;
    $k //= '';
    if ($MCP_CMD_KEY{$k}) { push @cmd, [$v, $cw]; return }   # a list of commands
    if ($MCP_CODE_KEY{$k} || ($io && $k =~ /^(?:input|keys|stdin)$/)) { push @code, [$v, $cw]; push @cmd, [$v, $cw] if $io; return }   # what a running program is sent can be a shell command or code
    return if $MCP_TEXT_KEY{$k} || length $v > 4096 || $v =~ /[\n\0]/;
    push @str, [$v, $cw];
  };
  $walk->($ti, '', 0, $cwd);
  for my $sc (@str) {
    my ($s, $cw) = @$sc; $s =~ s{^file://(?:localhost)?(?=/)}{}i; next if $s =~ m{^[A-Za-z][A-Za-z0-9+.-]*://};   # a URL is not a path; a file:// URL is
    my $r = real_path(cfg_expand($s), $cw) // next;
    if ($wr) { my $why = protected_target($r) // guard_input($r) // ($mv ? (cfg_inside_root($r) // gi_folder($r)) : undef); return config_gate($in, $r, $why) if $why }
    else { my $why = protected_target($r) // cfg_parent($r); return config_gate($in, $r, $why, 'opaque', $tool) if $why }
  }
  for my $c (@cmd) { my $g = bash_config_gate({%$in, cwd => $c->[1], tool_input => {command => $c->[0]}}); return $g if $g }
  for my $c (@code) { my $g = bash_config_gate({%$in, cwd => $c->[1], tool_input => {command => 'python3 -c ' . shq($c->[0])}}); return $g if $g }
  return config_gate($in, 'this call', 'a settings or guard path (code-guard could not read all of this call: it is nested more than 10 levels deep or holds more than 5000 values)', 'opaque', $tool) if $cut && canon($ti) =~ /\.claude|code-guard|settings/i;   # a limit hit denies a call that could name one, as in the Bash check
  return undef;
}
# ---------- PowerShell: the PowerShell tool, and pwsh or powershell run from a shell line (W6, review F24) ----------
# PowerShell text is not sh. A plain read passes (ps_reads_only); any other text is judged by its words once their spelling is made plain (cfg_ps_floor). Not seen: profiles, modules and
# scripts PowerShell runs by name, encodings other than base64, and paths built at run time in other ways (format strings, character codes, -replace and the like).
my %PS_READER = map { $_ => 1 } qw(get-content gc cat type select-string sls test-path get-item gi get-childitem gci ls dir resolve-path rvpa convert-path cvpa split-path join-path
  get-filehash format-hex fhx get-acl get-itemproperty gp get-itempropertyvalue gpv import-csv ipcsv import-powershelldatafile test-json convertfrom-json convertto-json convertfrom-csv
  convertto-csv convertfrom-stringdata select-object select where-object where ? foreach-object foreach % sort-object sort group-object group measure-object measure compare-object diff
  get-unique gu out-string out-null out-host oh format-list fl format-table ft format-wide fw write-output echo write-host write-verbose write-warning write-debug write-information
  get-location gl pwd set-location sl cd chdir push-location pushd pop-location popd get-date get-member gm start-sleep sleep jq);   # commands that only read or print, in lower case (on Linux and macOS sort, diff, cat, ls and the like are the system's own programs, which read too; sort is held to no -o)
my %PS_PURE = map { $_ => 1 } qw(tostring trim trimstart trimend tolower toupper tolowerinvariant toupperinvariant split substring contains containskey containsvalue startswith endswith
  indexof indexofany lastindexof padleft padright equals gettype gethashcode compareto normalize toarray tochararray getbytes getstring tobase64string frombase64string readtoend readline
  read peek close dispose isnullorempty isnullorwhitespace exists getfiles getdirectories getfilesystementries enumeratefiles enumeratedirectories getfilename getdirectoryname getextension
  getfullpath getfilenamewithoutextension combine join format concat getfolderpath getenvironmentvariable getenvironmentvariables readalltext readalllines readallbytes readlines openread
  opentext getattributes getlastwritetime getcreationtime match matches ismatch escape unescape getenumerator getvalue item);   # methods that only read or compute (Replace is not one: FileInfo.Replace writes)
my %PS_CTRL = map { $_ => 1 } qw(if elseif else while do until foreach try catch finally return break continue exit throw);
my %PS_CAST = map { $_ => 1 } qw(int int16 int32 int64 long uint16 uint32 uint64 short ushort byte sbyte char bool boolean string double float single decimal datetime datetimeoffset timespan
  guid version regex xml array hashtable ordered pscustomobject psobject object void uri io.fileinfo io.directoryinfo);   # types a value may be converted to: none opens a file when it is made from a string
my @PS_SETVAR = qw(outvariable errorvariable warningvariable informationvariable pipelinevariable);   # common parameters that set a variable
sub ps_reads_only {   # 1 when PowerShell text only reads: every command a known reader, no redirect but to $null, no method call but a pure one, no assignment but to a plain variable, no & or dot-sourcing, no script built from text; 0 for anything else, and for anything this reader does not know
  my $s = shift; return 0 unless defined $s && !ref $s && length $s && length($s) <= 65_536 && $s !~ /[^\t\n\r\f\x20-\x7e]/ && $s !~ /--%|#\s*requires\b/i;
  return eval { ps_ro_scan($s); 1 } ? 1 : 0;
}
sub ps_ro_scan {   # dies at the first thing that is not a plain read
  my $s = shift; my $len = length $s; pos($s) = 0; my $nest = 0;
  my $no = sub { die "not a plain read\n" };
  my ($scan, $dq, $post);
  my $var = sub {   # a variable at pos: its text, or undef
    return $1 if $s =~ /\G(\$\{(?:[^}\x60]|\x60.)*\})/gcs;
    return $1 if $s =~ /\G(\$(?:[A-Za-z_]\w*:)?\w+)/gc;
    return $1 if $s =~ /\G(\$[\$^?])/gc;
    return undef;
  };
  my $type = sub {   # a type literal at [: its name in lower case, without System. and blanks
    $s =~ /\G\[((?:[^\[\]\r\n]|\[(?:[^\[\]\r\n]|\[[^\[\]\r\n]*\])*\])*)\]/gc or $no->();
    my $t = $1; $no->() unless $t =~ /\A[\w.,\x60 \[\]]+\z/ && $t !~ /scriptblock/i;
    (my $n = lc $t) =~ s/[\s\x60]+//g; $n =~ s/\Asystem\.//; return $n;
  };
  my $sq = sub { $s =~ /\G(?:[^']|'')*'/gc or $no->() };   # after the opening quote of '...'
  $dq = sub {   # after the opening quote of "..." ($here: of a here-string): a $( ) in it is code
    my $here = shift;
    while (1) {
      $no->() if pos($s) >= $len;
      if ($here) { return if $s =~ /\G\r?\n"\@/gc }
      else { next if $s =~ /\G""/gc; return if $s =~ /\G"/gc }
      next if $s =~ /\G\x60./gcs;
      if ($s =~ /\G\$\(/gc) { $scan->(')'); next }
      $s =~ /\G(?:[^"\x60\$\r\n]+|.)/gcs;
    }
  };
  $post = sub {   # members and indexes glued to a value, where a method call must be a pure one: 'call' or 'index' when it stopped after the ( or [ that opens one
    while (1) {
      return '' if substr($s, pos($s), 2) eq '..';
      if ($s =~ /\G(?:\.|::|\?\.)/gc) {
        $s =~ /\G([A-Za-z_]\w*)/gc or $no->();   # a member named by a string, a variable or an expression
        my ($m, $p) = (lc $1, pos($s));
        $s =~ /\G\[[\w.,\[\] ]*\]/gc;   # .Method[T](...)
        if ($s =~ /\G\(/gc) { $no->() unless $PS_PURE{$m}; return 'call' }
        pos($s) = $p; next;
      }
      return 'index' if $s =~ /\G\??\[/gc;
      return '';
    }
  };
  $scan = sub {   # statements up to $close (the ) of a $( ) in a string), or to the end of the text
    my $close = shift; $no->() if ++$nest > 40;
    my @st = ({close => $close, kind => 'top', mode => 'stmt'}); my $f = $st[0];
    my $open = sub { my ($kind, $cl, $mode, $ret) = @_; $no->() if @st > 60; push @st, {close => $cl, kind => $kind, mode => $mode, ret => $ret}; $f = $st[-1] };
    my $after = sub {   # a value ended: what is glued to it is read now
      my $r = shift; $f->{mode} = $r; my $pf = $post->();
      $open->($pf, $pf eq 'call' ? ')' : ']', 'expr', $r) if $pf;
    };
    while (1) {
      if (pos($s) >= $len) { $no->() if @st > 1 || defined $close; $nest--; return }
      next if $s =~ /\G(?:[ \t\f]+|\x60\r?\n|\r(?!\n))/gc;
      if ($s =~ /\G<#/gc) { $s =~ /\G.*?#>/gcs or $no->(); next }
      if (substr($s, pos($s), 1) eq '#') { $no->() if pos($s) && substr($s, pos($s) - 1, 1) !~ /[\s;{(|]/; $s =~ /\G[^\n]*/gc; next }   # a comment; a # glued to a word is not read here
      my $m = $f->{mode};
      if ($s =~ /\G(\r?\n|;)/gc) {
        if ($f->{kind} eq 'hash') { $f->{mode} = 'key' }
        elsif ($m eq 'pipe') { $no->() if $1 eq ';' }
        else { $f->{mode} = 'stmt'; $f->{cmd} = undef }
        next;
      }
      if ($s =~ /\G([)}\]])/gc) {
        my $c = $1;
        if (@st == 1) { $no->() unless defined $close && $c eq $close; $nest--; return }
        $no->() unless $c eq $f->{close} && $m ne 'pipe';
        my $ret = $f->{ret}; pop @st; $f = $st[-1];
        if ($ret eq 'expr' || $ret eq 'arg') { $after->($ret) } else { $f->{mode} = $ret }
        next;
      }
      if ($m eq 'ctrl') {   # after if, while, foreach, else, try, catch, do: its ( ), its { }, catch's types
        if ($s =~ /\G\(/gc) { $open->('paren', ')', 'stmt', 'ctrl'); next }
        if ($s =~ /\G\{/gc) { $open->('block', '}', 'stmt', 'stmt'); next }
        if (substr($s, pos($s), 1) eq '[') { $type->(); next }
        next if $s =~ /\G,/gc;
        $no->();
      }
      if ($m eq 'key') {   # a key of a hashtable
        if ($s =~ /\G(?:[A-Za-z_][\w-]*|\d+)/gc) { $f->{mode} = 'kv'; next }
        if ($s =~ /\G'/gc) { $sq->(); $f->{mode} = 'kv'; next }
        if ($s =~ /\G"/gc) { $dq->(0); $f->{mode} = 'kv'; next }
        $no->();
      }
      if ($m eq 'kv') { $s =~ /\G=/gc or $no->(); $f->{mode} = 'stmt'; next }
      if ($m eq 'arg' || $m eq 'expr') {   # the end of a pipeline element, or a redirect
        if ($s =~ /\G(?:&&|\|\|)/gc) { $f->{mode} = 'stmt'; $f->{cmd} = undef; next }
        if ($s =~ /\G\|/gc) { $f->{mode} = 'pipe'; $f->{cmd} = undef; next }
        if ($s =~ /\G[*1-6]?>>?/gc) { next if $s =~ /\G&[1-6]/gc; $s =~ /\G[ \t]*/gc; $s =~ /\G\$null(?=[\s;|)}&]|\z)/gci or $no->(); next }   # only to $null, or one stream into another
        $no->() if $s =~ /\G[<&]/;
      }
      if ($m eq 'stmt' || $m eq 'pipe') {
        if ($s =~ /\G((?:[A-Za-z_?%]|\x60[^\r\n])(?:[\w.\\:?%-]|\x60[^\r\n])*)/gc) {   # a command name or a keyword
          my $tok = $1; $no->() unless pos($s) >= $len || substr($s, pos($s), 1) =~ /[\s;|)}({]/;
          (my $nm = lc $tok) =~ s/\x60//g; $nm =~ s/\Amicrosoft\.powershell\.(?:management|utility|core|security)\\//; $nm = 'jq' if $nm eq 'jq.exe';
          if ($m eq 'stmt' && $PS_CTRL{$nm}) { $f->{mode} = $nm =~ /\A(?:return|throw|exit|break|continue)\z/ ? 'stmt' : 'ctrl'; next }
          $no->() unless $PS_READER{$nm};
          $f->{cmd} = ($nm eq '%' || $nm eq 'foreach') ? 'foreach-object' : $nm; $f->{mode} = 'arg'; next;
        }
        $no->() if $m eq 'pipe';   # after a pipe, only a command
        if (substr($s, pos($s), 1) eq '$' && substr($s, pos($s) + 1, 1) ne '(') {   # a variable that starts a statement: an assignment only to a plain variable
          my $v = $var->() // $no->();
          if ($s =~ /\G[ \t]*(?:[-+*\/%]|\?\?)?=(?!=)/gc) { $no->() unless $v =~ /\A\$[A-Za-z_]\w*\z/ && lc($v) ne '$psdefaultparametervalues'; next }
          $after->('expr'); next;
        }
      }
      my $vr = $m eq 'arg' ? 'arg' : 'expr';   # a value: in a statement, an expression or a command's arguments
      my $strict = ($m eq 'arg' && defined $f->{cmd} && ($f->{cmd} eq 'foreach-object' || $f->{cmd} eq 'sort')) ? $f->{cmd} : '';
      if ($s =~ /\G\{/gc) { $no->() if $strict eq 'sort'; $open->('block', '}', 'stmt', $vr); next }
      if ($strict eq 'foreach-object') {   # ForEach-Object takes only script blocks here: a name given to it would call that method of each item
        ($s =~ /\G-([A-Za-z]\w*)(?=[\s;|)}]|\z)/gc && $1 =~ /\A[bpe]/i) or $no->(); next;
      }
      if ($s =~ /\G[\$\@]\(/gc) { $no->() if $strict; $open->('sub', ')', 'stmt', $vr); next }
      if ($s =~ /\G\(/gc) { $no->() if $strict; $open->('paren', ')', 'stmt', $vr); next }
      if ($s =~ /\G\@\{/gc) { $no->() if $strict; $open->('hash', '}', 'key', $vr); next }
      if ($s =~ /\G\@'[ \t]*\r?\n/gc) { $no->() if $strict; $s =~ /\G.*?\r?\n'\@/gcs or $no->(); $after->($vr); next }
      if ($s =~ /\G\@"[ \t]*\r?\n/gc) { $no->() if $strict; $dq->(1); $after->($vr); next }
      $no->() if substr($s, pos($s), 1) eq '@';   # splatting
      if ($s =~ /\G(['"])/gc) {
        my ($q, $p) = ($1, pos($s)); if ($q eq "'") { $sq->() } else { $dq->(0) }
        if ($strict) { my $t = substr($s, $p, pos($s) - $p - 1); $no->() if ($q eq '"' && $t =~ /[\$\x60]/) || $t =~ /\A-(?:-|[a-z]*o)/i }   # sort -o writes a file
        $after->($vr); next;
      }
      if (substr($s, pos($s), 1) eq '$') { $no->() if $strict; $var->() // $no->(); $after->($vr); next }
      if (substr($s, pos($s), 1) eq '[') {   # a type: a conversion only to a type that opens nothing; static members are read as above
        $no->() if $strict; my $n = $type->();
        if (substr($s, pos($s), 2) ne '::') { (my $b = $n) =~ s/(?:\[\])+\z//; $no->() unless $PS_CAST{$b} }
        $after->($vr); next;
      }
      if ($m eq 'arg') {
        if ($s =~ /\G-([A-Za-z_?][\w-]*)(:?)/gc) {   # a parameter
          my ($pn, $col) = (lc $1, $2);
          $no->() if $pn =~ /\A[oewip]v\z/ || (length($pn) >= 3 && grep { index($_, $pn) == 0 } @PS_SETVAR) || $pn =~ /\A(?:out|error|warning|information|pipeline)v/;   # these set a variable
          $no->() if $strict eq 'sort' && $pn =~ /\A(?:-|[a-z]*o)/;
          $no->() unless $col || pos($s) >= $len || substr($s, pos($s), 1) =~ /[\s;|)},]/;
          next;
        }
        if ($s =~ /\G((?:[^\s'"\$\@{}();|&<>,\x60]|\x60[^\r\n])(?:[^\s'"\${}();|&<>,\x60]|\x60[^\r\n])*)/gc) {   # a plain word
          $no->() if $strict eq 'sort' && $1 =~ /\A-/;
          $no->() if pos($s) < $len && substr($s, pos($s), 1) eq '(';   # x.Method( glued to a word
          next;
        }
        next if $s =~ /\G,/gc;
        $no->();
      }
      if ($s =~ /\G(?:0x[0-9a-f]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?)(?:[kmgtp]b)?[ld]?(?!\w)/gci) { $after->('expr'); next }
      $no->() if $s =~ /\G(?:\+\+|--|[-+*\/%]?=|\?\?=)/;   # an increment or an assignment (one to a plain variable at the start of a statement was read above)
      if ($s =~ /\G-[A-Za-z]+/gc || $s =~ /\G(?:\.\.|\?\?|[-+*\/%!,?:])/gc) { $f->{mode} = 'expr'; next }   # an operator
      if ($m eq 'expr' && $s =~ /\Gin(?![\w-])/gc) { next }   # foreach ($x in ...)
      $no->();
    }
  };
  my $ok = eval { $scan->(undef); 1 }; my $err = $@; undef $scan; undef $dq; undef $post;
  die $err unless $ok;
}
sub bash_word {   # a shell word as written, unquoted the way sh does it: [its text, 1 when the shell puts something in it that is not written there]. $( ), backticks and $NAME are kept as written; ~ and $HOME are the home folder
  my $s = shift // ''; $s =~ s/\A(?:[ \t]|\\\n)+//; my ($o, $dy, $i, $n) = ('', 0, 0, length $s);
  my $sub = sub { my $j = shift; my $e = substr($s, $j, 1) eq '$' ? cfg_paren_end($s, $j + 1) : cfg_bt_end($s, $j); $e = $n - 1 if $e >= $n; $o .= substr($s, $j, $e - $j + 1); $dy = 1; return $e + 1 };
  my $dol = sub { my $j = shift; $dy = 1 unless substr($s, $j) =~ /\A\$(?:HOME\b|\{HOME\})/ };
  while ($i < $n) {
    my $c = substr($s, $i, 1);
    if ($c eq '\\') { my $d = substr($s, $i + 1, 1); $o .= $d unless $d eq "\n"; $i += 2; next }
    if ($c eq "'") { my $j = index($s, "'", $i + 1); $j = $n if $j < 0; $o .= substr($s, $i + 1, $j - $i - 1); $i = $j + 1; next }
    if ($c eq '$' && substr($s, $i + 1, 1) eq "'") { my $j = $i + 2; while ($j < $n && substr($s, $j, 1) ne "'") { $j += substr($s, $j, 1) eq '\\' ? 2 : 1 } $j = $n if $j > $n; $o .= ansi_c(substr($s, $i + 2, $j - $i - 2)); $i = $j + 1; next }
    if ($c eq '"') {
      my $j = $i + 1;
      while ($j < $n && substr($s, $j, 1) ne '"') {
        my $d = substr($s, $j, 1);
        if ($d eq '\\') { my $e = substr($s, $j + 1, 1); $o .= $e =~ /[\$\x60"\\]/ ? $e : $e eq "\n" ? '' : "\\$e"; $j += 2; next }   # in double quotes a backslash stays, but before $ backtick " \ and a new line
        if (($d eq '$' && substr($s, $j + 1, 1) eq '(') || $d eq "\x60") { $j = $sub->($j); next }
        $dol->($j) if $d eq '$' && substr($s, $j + 1, 1) =~ /[\w{@*#?!\$-]/;
        $o .= $d; $j++;
      }
      $i = $j + 1; next;
    }
    if (($c eq '$' && substr($s, $i + 1, 1) eq '(') || $c eq "\x60") { $i = $sub->($i); next }
    $dol->($i) if $c eq '$' && substr($s, $i + 1, 1) =~ /[\w{@*#?!\$-]/;
    $dy = 1 if $c =~ /[*?\[{]/;   # a pattern or a brace list: sh puts other words in its place
    $o .= $c; $i++;
  }
  return [$o, $dy];
}
sub cfg_foreign {   # pwsh or powershell run from a shell line: [kind ('ps'), the text it runs (undef when it reads it from standard input or a file), 1 when that text is not known in full or more than it may run, the folder it is told to start in, operands handed to the text, 1 when it reads commands from standard input]
  my ($c, $w) = @_; return undef unless @$w;
  (my $p0 = $w->[0]) =~ tr{\\}{/}; (my $b = lc basename1($p0)) =~ s/\.(?:exe|com|bat|cmd)\z//;
  $b = 'cmd' if $b =~ /\A\$\{?comspec\}?\z/;   # cmd by the variable that names it
  return undef unless $b =~ /\A(?:pwsh(?:-preview)?|powershell|cmd)\z/;
  my ($cw0, $cwr) = ($c->{w} || [], $c->{wr} || []); my $off = @$cw0 - @$w;
  my $al = ($off >= 0 && @$cwr == @$cw0) ? 1 : 0;   # the words as written line up with the words given (a wrapper in front was peeled off): read them unquoted the way sh does (bash_word)
  if ($al) { for my $k (1 .. $#$w) { if (($cw0->[$off + $k] // "\0") ne $w->[$k]) { $al = 0; last } } }
  my (@t, @dy);
  for my $k (1 .. $#$w) { my $bw = $al ? bash_word($cwr->[$off + $k]) : [$w->[$k], 1]; push @t, $bw->[0]; push @dy, $bw->[1] }
  if ($b eq 'cmd') { my $p = cmd_parse(\@t, \@dy); return ['cmd', $p->[0], $p->[1], undef, undef, $p->[2]] }   # cmd.exe (W7)
  my $any = sub { my $from = shift; return (grep { $_ } @dy[$from .. $#dy]) ? 1 : 0 };
  my ($win, $wd, $odd) = ($b eq 'powershell' ? 1 : 0, undef, 0);
  for (my $k = 0; $k < @t; $k++) {
    my $x = $t[$k];
    return ['ps', undef, 1, $wd, undef, 1] if $x eq '-';
    if ($x !~ ($win ? qr{\A[-/]} : qr{\A-})) { return $win ? ['ps', join(' ', @t[$k .. $#t]), $odd || $any->($k), $wd, undef, $odd] : ['ps', undef, 1, $wd, undef, 0] }   # the first plain word: Windows PowerShell runs it and the rest as a command, pwsh a script file
    (my $o = lc $x) =~ s{\A(?:--?|/)}{}; my $att = $o =~ s/:.*\z//s;
    if ($o =~ /\A(?:c|co|com|comm|comma|comman|command)\z/) { my @r = @t[$k + 1 .. $#t]; return ['ps', undef, 1, $wd, undef, 1] if !@r || (@r == 1 && $r[0] eq '-'); return ['ps', join(' ', @r), $odd || $any->($k + 1), $wd, undef, $odd] }
    if ($o =~ /\A(?:cwa|commandwithargs)\z/) { return ['ps', $t[$k + 1], ($odd || !defined $t[$k + 1] || $any->($k + 1)) ? 1 : 0, $wd, join(' ', @t[$k + 2 .. $#t]), $odd] }   # the operands after the text are handed to it
    if ($o =~ /\A(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\z/) { my $d = $dy[$k + 1] ? undef : ps_decode($t[$k + 1]); return ['ps', $d, (defined $d ? $odd : 1), $wd, undef, $odd] }
    return ['ps', undef, 1, $wd, undef, ($t[$k + 1] // '') eq '-' ? 1 : 0] if $o =~ /\A(?:f|fi|fil|file)\z/;
    if ($o =~ /\A(?:wd|wo\w*)\z/) { if ($att) { ($wd = $x) =~ s/\A[^:]*://s } else { $wd = $t[$k + 1]; $k++ } next }
    if ($o =~ /\A(?:v|ve\w*|ex|ep|exe\w*|inp|if|inputf\w*|o|of|ou\w*|w|wi\w*|config\w*|cu\w*|settings\w*|ps\w*|ea|encodeda\w*)\z/) { $odd = 1 unless $o =~ /\A(?:ex|ep|exe\w*|inp|if|inputf\w*|o|of|ou\w*|w|wi\w*)\z/; $k++ unless $att; next }   # an option that takes a value
    $odd = 1 unless $o =~ /\A(?:nop\w*|noni\w*|nol\w*|sta|mta)\z/;   # any other option (a login shell, no exit, a server mode, a version) can run more than the text
  }
  return ['ps', undef, 1, $wd, undef, 1];   # no command: it reads one from standard input
}
sub cmd_parse {   # cmd.exe's words after its name, unquoted (W7): [the command its /C, /R or /K runs (undef when it reads its commands from standard input), 1 when that text is not known in full (a word the shell builds, a variable other than the home folder's, a switch the guard does not know), 1 when it reads commands from standard input after it (/K) or instead of it]. Git Bash's //c is /c, switches may run together (/q/c), and the command may start inside the switch word (/cdir runs dir)
  my ($t, $dy) = @_; my $odd = 0;
  for (my $k = 0; $k < @$t; $k++) {
    (my $s = $t->[$k]) =~ s{\A/+}{} or return [undef, 1, 1];   # a plain word before /C: cmd starts and reads standard input
    while (length $s) {
      if ($s =~ s{\A([ckr])}{}i) {
        my $stay = lc($1) eq 'k' ? 1 : 0;
        my $txt = join(' ', (length $s ? ($s) : ()), @$t[$k + 1 .. $#$t]);
        return [$txt, ($odd || (grep { $_ } @$dy[$k .. $#$dy]) || cmd_has_vars($txt)) ? 1 : 0, $stay];
      }
      next if $s =~ s{\A(?:[qdasuxy]|[efv](?::(?:on|off))?|t:[0-9a-f]{1,2})(?:/+|\z)}{}i;
      $odd = 1; last;   # a switch the guard does not know
    }
  }
  return [undef, 1, 1];   # no /C, /R or /K: it reads its commands from standard input
}
sub cmd_has_vars {   # 1 when cmd text has a variable other than the home folder's (%USERPROFILE%, %HOMEDRIVE%%HOMEPATH%, %HOME%): %NAME% or !NAME!, or their :~ and := forms (W7)
  my $t = shift // '';
  while ($t =~ /([%!])([A-Za-z_][^%!\s"&|<>^=:]*)(:[^%!\r\n]*)?\1/g) { return 1 unless $1 eq '%' && !defined $3 && $2 =~ /\A(?:USERPROFILE|HOMEDRIVE|HOMEPATH|HOME)\z/i }
  return 0;
}
sub cmd_var_mod {   # a cmd variable's value with its modifier (W7): ~start,length takes a piece (a negative number counts from the end), old=new replaces each old, *old=new everything up to the first old; letter case is ignored
  my ($v, $m) = @_; return $v unless defined $m && length $m;
  if ($m =~ /\A~(-?\d+)(?:,(-?\d+))?\z/) {
    my ($s, $l, $n) = ($1, $2, length $v);
    $s += $n if $s < 0; $s = 0 if $s < 0; $s = $n if $s > $n;
    my $e = !defined $l ? $n : $l < 0 ? $n + $l : $s + $l; $e = $n if $e > $n;
    return $e > $s ? substr($v, $s, $e - $s) : '';
  }
  return $v unless $m =~ /\A(\*?)([^=]+)=(.*)\z/s;
  my ($star, $old, $new) = ($1, $2, $3);
  if ($star) { my $i = index(lc $v, lc $old); return $i < 0 ? $v : $new . substr($v, $i + length $old) }
  $v =~ s/\Q$old\E/$new/gi; return $v;
}
sub cmd_expand {   # cmd text with its variables put in (W7): one set on the line before it (set NAME=value, set "NAME=value"; the /A and /P forms leave it not known) takes that value, in %NAME% and !NAME! and their :~ and := forms; the home folder's is $HOME, and any other becomes the braced $NAME, which the readers take as not known
  my $t = shift // ''; my @ev;
  my $look = sub { my ($k, $pos) = @_; my $v; for my $e (@ev) { last if $e->[0] > $pos; $v = $e->[2] if $e->[1] eq $k } return $v };
  my $put = sub {
    my ($s, $at) = @_;
    $s =~ s{([%!])([A-Za-z_][^%!\s"&|<>^=:]*)(?::([^%!\r\n]*))?\1}{ my ($nm, $md, $p0) = ($2, $3, $-[0]); my $v = $look->(lc $nm, $at // $p0); defined $v ? cmd_var_mod($v, $md) : (!defined $md && $nm =~ /\A(?:USERPROFILE|HOME)\z/i) ? '$HOME' : '$' . '{' . $nm . '}' }ge;
    return $s;
  };
  while ($t =~ /(?:\A|[\s&|(@"'])set\s+(\/[ap]\s+)?(?:"([A-Za-z_][^="\r\n]*)=([^"\r\n]*)"|([A-Za-z_][^=\s"&|<>]*)=([^&|\r\n]*))/gi) {
    my ($o, $k, $v, $at, $end) = ($1, defined $2 ? $2 : $4, defined $2 ? $3 : $5, $-[0], pos($t));
    push @ev, [$end, lc $k, $o ? undef : $put->($v, $at)];
  }
  return $put->($t);
}
my %CMD_READ = map { $_ => 1 } qw(type more findstr find dir echo where tree fc ver vol);   # cmd's known readers: its own type, dir, echo, ver and vol, and programs that only read (W7)
my %CMD_OWN = map { $_ => 1 } qw(type dir echo ver vol);
sub cmd_reads_only {   # 1 when cmd text only reads (W7): every command a known reader, no redirect but to nul, nothing grouped or escaped, no variable but the home folder's, find with no option of the GNU find that Git Bash puts first in PATH, and no file of a reader's name in the folder it runs in (cmd runs that one first); 0 for anything else
  my ($s, $cw) = @_; return 0 unless defined $s && length $s && length($s) <= 65_536 && $s !~ /[^\t\x20-\x7e]/;
  if ($s =~ /\A\s*"/) { $s =~ s/"//; $s =~ s/"([^"]*)\z/$1/ }   # /C takes away the first and the last quote when the text starts with one
  my (@cmds, $q); my $cur = '';
  for my $ch (split //, $s) {
    if ($q) { $cur .= $ch; $q = 0 if $ch eq '"'; next }
    if ($ch eq '"') { $q = 1; $cur .= $ch; next }
    return 0 if $ch =~ /[\^()!]/;
    if (($ch eq '&' || $ch eq '|') && $cur !~ /[<>]\z/) { push @cmds, $cur; $cur = ''; next }   # &, &&, | and || part commands (2>&1 does not)
    $cur .= $ch;
  }
  return 0 if $q; push @cmds, $cur; my $n = 0;
  for my $c (@cmds) {
    next unless $c =~ /\S/; $n++; my @w; pos($c) = 0;
    while (1) {
      $c =~ /\G\s*/gc; last if pos($c) >= length $c;
      if ($c =~ /\G\d?(>>?|<)(&\d)?\s*/gc) {
        my ($op, $dup) = ($1, $2);
        if (defined $dup) { return 0 if $op eq '<'; next }   # 2>&1
        $c =~ /\G((?:"[^"]*"|[^\s"<>&|])+)/gc or return 0;
        (my $tg = $1) =~ tr/"//d;
        return 0 if $op ne '<' && $tg !~ /\Anul:?\z/i;   # output goes only to nul
        next;
      }
      $c =~ /\G((?:"[^"]*"|[^\s"<>])+)/gc or return 0;
      push @w, $1;
    }
    $w[0] =~ s/\A\@+// if @w; shift @w if @w && !length $w[0];
    return 0 unless @w;
    (my $nm = lc shift @w) =~ s/\.(?:exe|com)\z//; $nm = 'echo' if $nm =~ /\Aecho[.:]/;
    return 0 unless $nm =~ /\A[a-z]+\z/ && $CMD_READ{$nm};
    return 0 if $nm eq 'find' && grep { /\A-/ } @w;   # GNU find: -delete, -exec and -fprint write
    return 0 if !$CMD_OWN{$nm} && cmd_planted($nm, $cw);
    for my $x (@w) { (my $y = $x) =~ s/%(?:USERPROFILE|HOMEDRIVE|HOMEPATH|HOME)%//gi; return 0 if $y =~ /%/ }
  }
  return $n ? 1 : 0;
}
sub cmd_planted {   # 1 when the folder cmd runs in has a file named for the program with any extension (findstr.bat), which cmd runs before the one in PATH, or when the folder can't be read (W7)
  my ($nm, $cw) = @_; return 1 unless defined $cw && length $cw;
  my $dh; opendir($dh, $cw) or (cg_os() eq 'windows' && opendir($dh, cg_path_walk($cw))) or return 1;
  my $hit = grep { /\A\Q$nm\E\./i } readdir $dh; closedir $dh;
  return $hit ? 1 : 0;
}
sub cmd_sh {   # cmd text in the form the sh reader takes (W7): its variables put in (cmd_expand), \ as /, ^ escapes as sh escapes, and the @ that hides a command, call in front of one and the .exe or .com of a program's name dropped
  my $t = cmd_expand(shift // '');
  $t =~ tr{\\}{/}; $t =~ s/\^(.)/\\$1/gs;
  $t =~ s/(\A|[&|(]\s*)\@+\s*/$1/g;
  $t =~ s/(\A|[&|(]\s*)call\s+/$1/gi;
  $t =~ s/(\A|[&|(]\s*)([^\s&|()<>]+)\.(?:exe|com)(?=[\s&|()<>]|\z)/$1$2/gi;
  return $t;
}
sub ps_b64_texts {   # the readable texts a base64 string decodes to: as UTF-16LE (what -EncodedCommand takes) and as plain bytes
  my $b = shift; require MIME::Base64; my $raw = MIME::Base64::decode_base64($b); my @o;
  return () unless length $raw;
  if (length($raw) % 2 == 0) { my $u = join('', map { chr } unpack('v*', $raw)); push @o, $u if $u =~ /\A[\t\n\r\x20-\x7e]+\z/ }
  push @o, $raw if $raw =~ /\A[\t\n\r\x20-\x7e]+\z/;
  return @o;
}
sub cfg_ps_link {   # the word of PowerShell or cmd text (its spelling made plain) that makes a link: mklink, fsutil hardlink, ln, Sysinternals junction, New-Item -ItemType or -Type with a link type (New-Item takes the first type its value starts, and a wildcard), the .NET calls; undef when there is none
  my $n = shift;
  return $1 if $n =~ /(?<![\w.\$-])(mklink|linkd|junction(?:64)?|g?ln)(?:\.exe)?(?![\w.-])/i;
  return $1 if $n =~ /(?<![\w-])(symboliclink|symlink|hardlink)(?![\w-])/i;
  return $1 if $n =~ /(create(?:as)?symboliclink|createhardlink)/i;
  while ($n =~ /(?<![\w-])(-(?:it|ty)\w*)\s+['"]?([^\s'";|)}]*)/gi) {
    my ($p0, $v0) = ($1, $2); my ($p, $v) = (lc $p0, lc $v0); next unless length $v && (index('-itemtype', $p) == 0 || index('-type', $p) == 0);
    return "$p0 $v0" if $v =~ /[*?\[\$]/ || grep { index($_, $v) == 0 } qw(symboliclink junction hardlink);
  }
  return undef;
}
sub cfg_ps_floor {   # PowerShell (or cmd) text that is not a plain read: [why, what, verb] when, its spelling made plain, it makes a link to or in a .claude folder or a settings file, turns the hooks off, has a word that names a protected path, names a .claude folder, mentions .claude together with settings or code-guard, or runs in a protected folder. Backtick escapes, backslashes, the home folder's variables and pieces joined with + are undone, a plain variable set from text takes its value, and a base64 string in it is read as text too. Letter case is ignored. $unk: the folder it starts in is not known
  my ($t, $cw, $kind, $unk) = @_; return undef unless defined $t && length $t; $kind //= 'ps';
  if (defined $cw && cg_os() eq 'windows') { $cw =~ tr{\\}{/}; $cw =~ s{\A([A-Za-z]):(?=/|\z)}{'/' . lc $1}e }   # C:\x as Git Bash writes it
  my $n = $t; $n =~ tr/\0//d;
  my $cmdish = ($kind eq 'cmd' || $n =~ /(?<![\w.\$-])cmd(?:\.exe)?(?![\w.-])/i) ? 1 : 0;   # cmd text, or PowerShell text that runs cmd: cmd's own spelling is made plain too (W7)
  { my @dec; while ($n =~ /(?<![A-Za-z0-9+\/=])([A-Za-z0-9+\/]{12,}={0,2})(?![A-Za-z0-9+\/=])/g) { my $b = $1; next if length($b) % 4; push @dec, ps_b64_texts($b); last if @dec > 20 } $n .= "\n" . join("\n", @dec) if @dec }   # an encoded command, or a path decoded as it runs
  $n =~ s/\x60\r?\n/ /g; $n =~ s/\x60(.)/$1/gs;   # the escape character
  $n =~ s/\^(.)/$1/gs if $cmdish;
  $n =~ tr{\\}{/};
  $n =~ s{\$\{env:(?:USERPROFILE|HOME)\}|\$env:(?:USERPROFILE|HOME)\b|\$\{HOME\}|\$HOME\b|\$\{?env:HOMEDRIVE\}?\$\{?env:HOMEPATH\}?|%(?:USERPROFILE|HOME)%|%HOMEDRIVE%%HOMEPATH%}{\$HOME}gi;
  $n = cmd_expand($n) if $cmdish;   # a variable set on the line takes its value, any other is not known (W7)
  $n =~ s/(?<=\s)(-[A-Za-z]\w*):(?=\S)/$1 /g;   # -Path:value
  for my $round (1 .. 6) {   # pieces joined with + become one, and a plain variable set from text takes its value
    my $was = $n;
    $n =~ s/(['"])([^'"\r\n]*)\1\s*\+\s*(['"])([^'"\r\n]*)\3/$1$2$4$1/g;
    $n =~ s/(\$[A-Za-z_]\w*)\s*\+\s*(['"])([^'"\r\n]*)\2/"$1$3"/g;
    $n =~ s/(['"])([^'"\r\n]*)\1\s*\+\s*(\$[A-Za-z_]\w*)/"$2$3"/g;
    my %v; while ($n =~ /\$([A-Za-z_]\w*)\s*=\s*(['"])([^'"\r\n]{1,400})\2/g) { $v{lc $1} = $3 unless lc($1) eq 'home' }
    for my $k (sort keys %v) { my $val = $v{$k}; $n =~ s/\$(?:\Q$k\E\b|\{\Q$k\E\})(?!\s*=)/$val/gi }
    last if $n eq $was;
  }
  $n =~ s{(?<![\w.])([A-Za-z]):/}{'/' . lc($1) . '/'}ge if cg_os() eq 'windows';   # D:/x as Git Bash writes it
  return ['Claude Code settings or the code-guard files', "command text $1", 'change'] if $n =~ /(disableAllHooks|allowManagedHooksOnly|CLAUDE_CONFIG_DIR)/i;
  return ['Claude Code settings or the code-guard files', "command text $1 set", 'change'] if $n =~ $CFG_HFSET;   # Claude Code's own variables that start it without these hooks or change how they run, being set (reading one is fine) (G18)
  for my $v (cfg_unescape_views($t)) { return ['Claude Code settings or the code-guard files', "command text $1 (written with escapes)", 'change'] if $v =~ /(disableAllHooks|allowManagedHooksOnly)/i }   # the key spelled with JSON or PowerShell escapes (G18-1)
  return ['Claude Code settings or the code-guard files', "command text claude $1", 'change'] if $n =~ /\bclaude\b/i && $n =~ /(?<![\w-])(--bare|--safe-mode|--settings)(?![\w-])/i;   # any letter case: Windows finds claude.exe as Claude
  return ['Claude Code settings or the code-guard files', 'command text claude --setting-sources without user', 'change'] if $n =~ /\bclaude\b/i && $n =~ /(?<![\w-])--setting-sources(?:=|\s+)(?!['"]?[^\s'"]*\buser\b)/i;   # the user settings, which hold these hooks, left out
  return ['Claude Code settings or the code-guard files', "command text claude with $1 changed", 'change'] if $t =~ /(?<![\w.-])claude(?:-code)?(?:\.exe|\.cmd|\.ps1)?(?![\w.\/\\-])/i && $t =~ $CFG_HFSETALL;   # claude started in a text that sets HOME, USERPROFILE, PATH and the like for it (G18-3): $env:, a -Environment table, cmd's set
  if (defined(my $mk = cfg_ps_link($n))) {   # a link made in a .claude folder, or whose words name one, a settings file or a managed settings location: the words don't say which is the link and which its target, so both count
    my $cwn = $cw // ''; $cwn =~ tr{\\}{/}; my $named = $cwn =~ m{(?:\A|/)\.claude(?:/|\z)}i ? $cwn : undef;
    pos($n) = undef;
    while (!defined $named && $n =~ /([^\s'"\x60,;()<>|&{}]+)/g) {
      my $x = $1; my $lx = lc $x;
      $named = $x if $lx =~ m{/etc/claude-code(?![\w.-])} || grep { $_ eq '.claude' || $_ eq 'claudecode' || /\Asettings[\w.-]*\.json/ || /managed-settings/ } split m{/+}, $lx;
    }
    return ['Claude Code settings or the code-guard files', "a link ($mk) to or in a .claude folder or a settings file: " . clip($named, 200), 'change'] if defined $named;
  }
  local $CFG_UNKCWD = ($CFG_UNKCWD || $unk || ($n =~ /(?<![\w-])(?:set-location|sl|cd|chdir|push-location|pushd|pop-location|popd)(?![\w-])/i && $n =~ /\.cla|\$|~|\.\.|[*?]/i)) ? 1 : 0;   # the folder can change on the way
  my $cnt = 0; pos($n) = undef;
  while ($n =~ /([^\s'"\x60,;()<>|&{}]+)/g) {   # each word that can be a path, judged as one in the folder the command starts in
    my $x = $1; next unless $x =~ m{[/~*?]|\.\.|\.claude|settings|code-guard|claude-?code|prompt\.json}i;
    if (++$cnt > 3000) { return ['a settings or guard path (more words than code-guard can check)', 'command text'] if $n =~ /\.claude|code-guard|settings/i; last }
    my $r = cfg_names_word($x, $cw, {}, 0, ($x =~ /[*?\[\$]/ ? 0 : 1)); return $r if $r;
  }
  pos($n) = undef;
  while ($n =~ /(["'])([^"'\r\n]*\s[^"'\r\n]*)\1/g) {   # a quoted path with a blank in it (C:\Program Files\...) is one word (W7)
    my $x = $2; $x =~ s/\A\s+|\s+\z//g; next unless $x =~ m{/} && length $x < 4096;
    if (++$cnt > 3000) { return ['a settings or guard path (more words than code-guard can check)', 'command text'] if $n =~ /\.claude|code-guard|settings/i; last }
    my $r = cfg_names_word($x, $cw, {}, 1, ($x =~ /[*?\[\$]/ ? 0 : 1)); return $r if $r;
  }
  return ['a .claude folder (it can hold settings files)', '.claude'] if $n =~ m{(?:\A|[\s'"\x60,;()<>|&=\[\]{}])\.claude/?(?=\z|[\s'"\x60,;()<>|&=\[\]{}])}i;
  (my $pt = $n) =~ s/(?<![\w-])(code-guard|settings)(?=-)/$1 . 'x'/gie;   # code-guard-notes and settings-old are other names
  return ['text that mentions .claude together with settings or code-guard', 'command text'] if cfg_text_pair($pt);
  my $rcw = real_path($cw // '/', '/'); my $cp = defined $rcw ? (protected_target("$rcw/x") // cfg_parent($rcw)) : undef;   # run in a folder that holds settings, or in the code-guard folder: it can change them without naming them
  return [$cp, $rcw] if $cp;
  if (($kind eq 'ps' || $cmdish) && $n =~ /(?<![\w.-])(?:git|gh)(?:\.exe)?(?![\w-])/i) { my $g = cfg_ps_git($n, $cw, $unk, $kind); return $g if $g }   # git that rewrites the working tree, asked of git as for Bash (review G12-3; cmd, W7)
  return undef;
}
sub cfg_ps_git {   # PowerShell text: [why, what, 'change'] for the first protected file a git (or gh) command in it would rewrite in a working tree, asked of git as for a Bash command (cfg_git_tree). Set-Location, cd, Push-Location and the like move the folder git is asked in; one the text can't resolve, Pop-Location, or git's folder set through the environment leaves it unknown, which refuses the git command
  my ($t, $cw, $unk, $kind) = @_;
  my $cmds = cfg_lex(($kind // 'ps') eq 'cmd' ? $t : ps_text($t)); my ($cur, $cunk) = ($cw // '/', $unk ? 1 : 0);
  $cunk = 1 if $t =~ /\bGIT_(?:DIR|WORK_TREE|INDEX_FILE|COMMON_DIR|CEILING_DIRECTORIES|DISCOVERY_ACROSS_FILESYSTEM)\b/i;
  for my $c (@$cmds) {
    my @w = grep { length } @{$c->{w}}; shift @w while @w && $w[0] =~ /\A[&.]\z/;   # the call and dot operators
    if (($kind // 'ps') eq 'cmd') { $w[0] =~ s/\A\@+// if @w; shift @w if @w && !length $w[0]; shift @w if @w && lc $w[0] eq 'call' }   # cmd: the @ that hides a command, and call
    next unless @w;
    (my $b = lc basename1($w[0])) =~ s/\.exe\z//;
    my @a = @w[1 .. $#w];
    if ($b =~ /\A(?:cd|chdir|sl|set-location|pushd|push-location|popd|pop-location)\z/) {
      my @p; for (my $i = 0; $i < @a; $i++) { my $x = $a[$i]; if ($x =~ /\A-(?:path|literalpath|lp|pspath)\z/i) { push @p, $a[++$i] if $i + 1 < @a; next } next if $x =~ /\A-/ || $x =~ m{\A/d\z}i; push @p, $x }   # cmd's cd /d
      my $e = (@p == 1 && $b !~ /\Apop/) ? cfg_expand($p[0]) : undef;
      my $r = (defined $e && $e !~ /[\$\x60*?\[{]/) ? real_path($e, $cur) : undef;
      if (defined $r && -d $r) { $cur = $r } else { $cunk = 1 }
      next;
    }
    if ($b eq 'cmd') { my $p = cmd_parse(\@a, [(0) x @a]); if (defined $p->[0]) { my $g = cfg_ps_git($p->[0], $cur, $cunk, 'cmd'); return $g if $g } next }   # cmd /c git ... (W7)
    next unless $b eq 'git' || $b eq 'gh';
    my @h = cfg_git_tree(\@a, $cur, $cunk, {}, {}, 0, $c, $b eq 'gh', 0);
    return $h[0] if @h;
  }
  return undef;
}
sub bash_config_gate {   # D2 for Bash, Monitor and PowerShell: writes to settings files or the code-guard folder, runs of its installer, Claude Code starts without these hooks (cfg_hits), then the known-readers pass (cfg_opaque): a command that names a protected path and is not a known reader is a change. PowerShell text is not sh: a plain read passes and any other text is judged by its words (cfg_ps_floor). A limit hit while checking (size, time, depth, a cap on expansions) denies a command that has a program other than a known reader and any text that could name a protected path. Indirect routes (scripts run by name, encodings, paths built at run time) are only partly seen.
  my $in = shift; my $ps = ($in->{tool_name} // '') eq 'PowerShell' ? 1 : 0;
  my $ti = tin($in);
  my $cmd = $ti->{command}; return undef unless defined $cmd && !ref $cmd && length $cmd;
  $cmd =~ tr/\0//d;   # a NUL byte cannot reach a program argument; dropping it keeps '~/.cla<NUL>ude/settings.json' protected and keeps Perl from warning about NUL in a path
  if (my $rk = reg_policy_text($cmd, $ps)) { return config_gate($in, "command text $rk", 'a managed settings location of Claude Code') }   # Windows' policy registry keys of Claude Code: a plain-text check, for reg, regedit, regini, .NET, and the registry provider in the PowerShell tool or a powershell run
  if (length($cmd) > 262_144) { my $c2 = $cmd =~ /\.claude\/projects/i ? cfg_strip_projects($cmd) : $cmd; return config_gate($in, 'a command longer than 256 KB', 'Claude Code settings or the code-guard files (too long to check)') if grep { /\.claude\/settings|disableAllHooks|allowManagedHooksOnly|CLAUDE_CONFIG_DIR|code-guard/ || $_ =~ $CFG_HFNAME } cfg_unescape_views($c2) }
  my $cwd = $in->{cwd}; $cwd = '/' unless defined $cwd && !ref $cwd && length $cwd;
  %CFG_FLAG = (); %CFG_B = (); %CFG_LINKS = (); %PT_STATC = (); %CFG_LIVE = (); $CFG_UNKCWD = 0; $CFG_GDIRTY = 0; $CFG_GITEND = undef; $CFG_DOTS = ($cmd =~ /g_*l_*o_*b_*d_*o_*t_*s|d_*o_*t_*g_*l_*o_*b|\((?:#q)?[A-Za-z.^\/=@*+<>0-9-]*D[A-Za-z.^\/=@*+<>0-9-]*\)/i) ? 1 : 0;
  if ($ps) {   # a plain read passes; anything else is judged by its words, their spelling made plain
    return undef if ps_reads_only($cmd);
    %CFG_RPC = (); cfg_budget_start();
    my $h = eval { cfg_ps_floor($cmd, $cwd, 'ps', 0) };
    if ($@) { note_error('PowerShell settings check failed: ' . substr($@, 0, 200)); $h = cfg_innocent($cmd) ? undef : ['a settings or guard path (code-guard could not finish checking this command)', 'unparsed command'] }   # a failure of the check treats a command that could name one as a change
    return $h ? config_gate($in, $h->[1], $h->[0], $h->[2] // 'opaque', 'a command that is not a plain read') : undef;
  }
  my ($h) = cfg_hits($cmd, $cwd);
  if (!$h) {
    %CFG_RPC = (); delete $CFG_FLAG{nsub};   # each pass counts the substitutions it follows on its own, so the limit of 300 holds per pass (the two passes together tripped it at 151)
    my @o = eval { cfg_opaque($cmd, $cwd) };
    if (my $err = $@) { note_error('known-readers pass failed: ' . substr($err, 0, 200)); my ($lim) = $err =~ /\Aknown-readers pass over its (.+?)\n?\z/s; @o = cfg_innocent($cmd) ? () : ([defined $lim ? "it went over its $lim" : 'an error stopped the check', 'the command', 'unchecked']) }   # a failure of the check treats a command that could name one as a change
    elsif (!@o && $CFG_FLAG{capped} && ($CFG_FLAG{hidden} || $CFG_FLAG{nr}) && !cfg_innocent($cmd)) { @o = (['it hit a limit: ' . $CFG_FLAG{capped}, 'the command', 'unchecked']) }
    ($h) = @o;
  }
  return undef unless $h;
  return config_gate($in, $h->[1], $h->[0], $h->[2], $h->[3]);
}

sub reg_policy_text {   # plain text: what a command that writes Claude Code's policy registry keys on Windows (the Settings value under HKLM or HKCU SOFTWARE\Policies\ClaudeCode, a managed settings location) uses to write them, or undef. A writer: reg add, delete, copy, restore or load; .NET's Microsoft.Win32.Registry, Python's winreg, WMI's StdRegProv and the Group Policy cmdlets that set registry values; and, in PowerShell text (the PowerShell tool, or a line that runs powershell or pwsh) that names a registry drive, the provider's cmdlets and their aliases. Its target: that key, a key below it, a key that holds it (a hive, SOFTWARE, Policies, also WOW6432Node and a user's hive under HKU), the names Policies and ClaudeCode both in the text (a key named in pieces). A program that applies a file of changes the guard can't read (reg import, regedit, regini, LGPO) counts whatever the text names, where the text runs it (a search for its name or a message that mentions it does not). Any letter case; PowerShell's backtick escapes are dropped first. Fail closed by class: parsed words can replace this text match
  my ($t, $ps) = @_; return undef unless defined $t && !ref $t && length $t;
  (my $n = $t) =~ tr{\\}{/};
  $ps = 1 if $n =~ /(?<![\w.-])(?:powershell|pwsh)(?:\.exe)?(?![\w.-])/i;
  $n =~ s/\x60//g if $ps;   # PowerShell's escape character (in sh a backtick runs a command: kept)
  my $at = qr{(?:\A|[;&|(\{\n\x60]|\$\(|(?<![\w-])(?:then|do|else|exec|command|sudo|nohup|start|winpty|xargs|call|Start-Process|saps|-c\w*|/[ck]|-FilePath))\s*['"]?(?:[^\s'";&|]*/)?}i;   # where the text runs a program: at its start, after ; & | ( { $( or a backtick, or after a word that runs the next one (bash -c, cmd /c, Start-Process), the program's folder allowed
  my ($w, $file);
  if ($n =~ /$at(regedit|regedt32|regini|lgpo)(?:\.exe)?(?![\w.-])/i) { ($w, $file) = ($1, 1) }
  elsif ($n =~ /$at(?:reg(?:\.exe)?['"]?\s+(?:-Arg\w*\s+)?(?:@\(\s*)?['"]?import)(?![\w.-])/i) { ($w, $file) = ('reg import', 1) }
  elsif ($n =~ /(?<![\w.\$-])reg(?:\.exe)?['"]?\s+(?:-Arg\w*\s+)?(?:@\(\s*)?['"]?(add|delete|copy|restore|load)(?![\w.-])/i) { $w = 'reg ' . lc $1 }   # also as Start-Process's argument list
  elsif ($n =~ /(Microsoft\.Win32\.Registry|\[(?:Microsoft\.Win32\.)?Registry(?:Key)?\]|\.(?:CreateSubKey|DeleteSubKey(?:Tree)?|DeleteValue|SetValue|OpenSubKey|OpenBaseKey|OpenRemoteBaseKey)\s*\(|(?<![\w.-])_?winreg(?![\w-])|StdRegProv|(?:Set|Remove)-GP(?:Pref)?RegistryValue|(?:Set|Remove)-PolicyFileEntry)/i) { $w = $1 }
  elsif ($ps && $n =~ m{(?<![\w.-])(?:HKLM|HKCU|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_USERS):|Registry::|PSProvider\W+Registry}i
         && $n =~ /(?<![\w.\$-])(Set-ItemProperty|New-ItemProperty|New-Item|Remove-Item|Remove-ItemProperty|Copy-Item|Rename-Item|Move-Item|Set-Item|Clear-Item|Clear-ItemProperty|Rename-ItemProperty|Copy-ItemProperty|Move-ItemProperty|sp|ni|ri|rp|rm|rmdir|rd|del|erase|cpi|cp|copy|rni|ren|mi|mv|move|si|cli|clp|rnp|cpp|mp|mkdir|md)(?![\w.-])/i) { $w = $1 }
  return undef unless defined $w;
  my @want = qw(software policies claudecode);
  my $under = sub {   # 1 when the key path parts (after the hive) are that key, a key below it or a key that holds it; a part may hold * or ?
    my ($k, @c) = (0, @_);
    for my $x (@c) { last if $k >= @want; next if $k == 1 && $x =~ /^wow6432node\z/i; (my $re = quotemeta $x) =~ s/\\\*/.*/g; $re =~ s/\\\?/./g; return 0 unless $want[$k] =~ /^$re\z/i; $k++ }
    return 1;
  };
  while ($n =~ m{(?<![\w.-])(?:(?:Microsoft\.PowerShell\.Core/)?Registry::)?(HKLM|HKCU|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_USERS)(?=[:/\s'";,)|]|\z)(?::)?((?:/[^\s'";,)|]*)?)}gi) {
    my ($hv, $rest) = (uc $1, $2); my @c = grep { length } split m{/+}, $rest; shift @c if $hv eq 'HKU' || $hv eq 'HKEY_USERS';   # a user's hive: its SID
    return "$w, on $hv" . (@c ? '/' . join('/', @c) : '') if $under->(@c);
  }
  while ($n =~ m{(?<![^\s'"(,=])(SOFTWARE(?:/+[^\s'"/;,)|]+)*)}gi) { my $k = $1; return "$w, on $k" if $under->(grep { length } split m{/+}, $k) }   # a key named without its hive, as .NET, winreg and WMI take it (a word of its own: C:/Software is a folder)
  return "$w, with Policies and ClaudeCode in the text" if $n =~ /(?<![\w.-])Policies(?![\w.-])/i && $n =~ /(?<![\w.-])ClaudeCode(?![\w.-])/i;
  return "$w, a file of changes the guard can't read" if $file;
  return undef;
}
# ---------- shell analysis ----------
my %PS_WEB = ('invoke-webrequest' => 'Invoke-WebRequest', iwr => 'Invoke-WebRequest', 'invoke-restmethod' => 'Invoke-RestMethod', irm => 'Invoke-RestMethod');   # PowerShell's web cmdlets and their aliases, in lower case
my $PS_NET_API = qr/(?<![\w-])(?:(?:System\.)?Net\.(?:WebClient|(?:Http|Ftp|File)?WebRequest|Http\.HttpClient(?:Handler)?|Sockets\.(?:TcpClient|UdpClient|Socket|TcpListener|NetworkStream)|Dns|NetworkInformation\.Ping|Mail\.SmtpClient|Security\.SslStream|HttpListener)|(?:MSXML2|Microsoft)\.(?:Server)?XMLHTTP(?:\.[\d.]+)?|WinHttp\.WinHttpRequest(?:\.[\d.]+)?|InternetExplorer\.Application|Add-BitsFile|Resume-BitsTransfer|New-WebServiceProxy|Send-MailMessage|Test-NetConnection|Resolve-DnsName|Test-Connection|(?:Enter|New)-PSSession|Invoke-Command\b[^\n;|]*?\s-(?:ComputerName|Cn|HostName|ConnectionUri|Session))(?![\w-])/i;   # PowerShell's other ways to the network: the .NET network classes, the COM HTTP objects, BITS, remoting and the network cmdlets
sub ps_net_scan {   # PowerShell text that reaches the network through .NET, COM, BITS or remoting, which the per-command reading does not see as a call: a possible-call note, as for python -c and node -e network code (review G15-1)
  my ($t, $ctx, $what) = @_; return unless defined $t && $t =~ $PS_NET_API;
  my ($m) = $t =~ /($PS_NET_API)/; $m =~ s/\s+/ /g; my $s = ($what // 'PowerShell code') . ' uses ' . head($m);
  return if grep { $_->{kind} eq 'script-network' && $_->{summary} eq $s } @{$ctx->{r}{possible}};   # the same text read twice (PowerShell that runs pwsh -Command) is one note
  add_possible($ctx, 'script-network', $s);
}
my %BITS_PARAM = ((map { $_ => 1 } qw(source destination transfertype displayname description priority credential authentication proxyusage proxylist proxybypass proxycredential retryinterval retrytimeout transferpolicy customheaders customheaderswriteonly notifyflags notifycmdline maxdownloadtime certstorelocation certstorename certhash usestoredcredential)),
  (map { $_ => 0 } qw(asynchronous suspended dynamic whatif confirm verbose debug)));   # Start-BitsTransfer's parameters: 1 takes a value
sub ps_bits {   # Start-BitsTransfer: a web read like Invoke-WebRequest; -Source (or the first plain word) is the URL list, and -TransferType Upload or UploadReply sends a file (review G15-1)
  my ($w, $ctx) = @_; my @a = ps_splat($ctx, @$w[1 .. $#$w]); my ($src, $up, @pos);
  for (my $i = 0; $i < @a; $i++) {
    if ($a[$i] =~ /\A-([A-Za-z]+)(?::(.*))?\z/s) {
      my ($n, $v) = (lc $1, $2); my @m = grep { index($_, $n) == 0 } keys %BITS_PARAM; my $p = exists $BITS_PARAM{$n} ? $n : @m == 1 ? $m[0] : undef;
      next unless defined $p && $BITS_PARAM{$p};
      $v = $a[++$i] // '' unless defined $v;
      if ($p eq 'source') { $src = $v } elsif ($p eq 'transfertype') { $up = 1 if $v =~ /\Aupload/i }
      next;
    }
    push @pos, $a[$i];
  }
  $src //= $pos[0];
  my @u = grep { length } split /,/, ($src // '');
  return if @u && !grep { !url_local($_) } @u;
  my @dn = grep { defined } map { github_local_deny($_, $up ? {skip => 1} : undef) } @u;
  my ($deny) = ((grep { !ref $_ || $_->{hard} } @dn), @dn);
  add_item($ctx, {kind => 'Start-BitsTransfer', key => join(' ', 'Start-BitsTransfer', @a), summary => head(join(' ', $w->[0], @a)), local_deny => $deny,
    save => ((@u && !grep { !github_url($_) } @u) ? 1 : 0), state => ((grep { url_state($_) } @u) ? 1 : 0), secret => may_print_secret('Start-BitsTransfer', @a)});
}
my %PS_PARAM = ((map { $_ => 0 } qw(usebasicparsing usedefaultcredentials disablekeepalive passthru skipcertificatecheck skipheadervalidation skiphttperrorcheck noproxy allowunencryptedauthentication
    allowinsecureredirect preserveauthorizationonredirect preservehttpmethodonredirect resume proxyusedefaultcredentials followrellink verbose debug vb db)),
  (map { $_ => 1 } qw(uri method custommethod body infile outfile headers contenttype useragent websession sessionvariable sv credential certificate certificatethumbprint proxy proxycredential
    timeoutsec connectiontimeoutseconds operationtimeoutseconds maximumredirection maximumretrycount retryintervalsec transferencoding authentication token sslprotocol form httpversion
    responseheadersvariable rhv statuscodevariable unixsocket maximumfollowrellink erroraction warningaction informationaction progressaction errorvariable warningvariable informationvariable
    outvariable outbuffer pipelinevariable ea wa infa proga ev wv iv ov ob pv)));   # their parameters, in lower case: 1 takes a value, 0 is a switch
my %GQL_OBJ = map { $_ => 1 } qw(oid abbreviatedOid text byteSize isBinary isTruncated entries name path type mode extension size lineCount object message messageHeadline messageBody
  committedDate authoredDate author committer tagger email date parents nodes edges node totalCount tree additions deletions changedFiles changedFilesIfAvailable target);   # the fields of a git object (blob, tree, commit, tag) that a clone holds: a GraphQL query that asks for any other gets no rule 1
my %NETCMD = map { $_ => 1 } qw(curl wget http https xh httpie curlie aria2c axel lynx links w3m elinks nc ncat netcat socat telnet ftp tftp lftp
  dig nslookup host whois ping ping6 traceroute traceroute6 mtr arping nmap networkquality networkQuality speedtest speedtest-cli iperf iperf3);
my %CLOUD = map { $_ => 1 } qw(aws gcloud gsutil bq az kubectl helm terraform pulumi doctl flyctl fly heroku vercel netlify firebase wrangler supabase
  stripe ngrok cloudflared tailscale oc eksctl argocd vault consul nomad jfrog sentry-cli);
my %INTERP = map { $_ => 1 } qw(python python2 python3 pypy pypy3 node nodejs deno ruby perl php lua Rscript swift osascript tclsh groovy kotlin);
my %SHELL = map { $_ => 1 } qw(sh bash zsh dash ksh mksh fish csh tcsh);
my %LOCALCMD = map { $_ => 1 } qw(for case select esac in ]] [ test echo printf true false : return exit break continue shift wait read local unset alias
  unalias type which whereis hash set shopt declare typeset readonly let history jobs fg bg kill umask ulimit cat grep egrep fgrep rg ag ack sed awk gawk
  head tail less more wc sort uniq cut tr tee ls stat file diff cmp jq yq mkdir rm rmdir cp mv ln touch chmod chown basename dirname realpath readlink
  date sleep pwd);
my %GIT_BUILTIN = map { $_ => 1 } qw(add am annotate apply archive bisect blame branch bundle cat-file check-attr check-ignore checkout cherry cherry-pick citool clean clone
  column commit commit-graph commit-tree config count-objects credential describe diff diff-files diff-index diff-tree difftool fast-export fast-import fetch fetch-pack
  filter-branch for-each-ref for-each-repo format-patch fsck gc get-tar-commit-id grep gui hash-object help hook http-fetch http-push index-pack init instaweb interpret-trailers
  log ls-files ls-remote ls-tree mailinfo mailsplit maintenance merge merge-base merge-file merge-tree mktag mktree multi-pack-index mv name-rev notes p4 pack-objects
  pack-refs patch-id prune prune-packed pull push range-diff read-tree rebase reflog remote repack replace request-pull rerere reset restore rev-list rev-parse revert rm
  send-email send-pack shortlog show show-branch show-index show-ref sparse-checkout stage stash status stripspace submodule svn switch symbolic-ref tag unpack-file
  unpack-objects update-index update-ref update-server-info var verify-commit verify-pack verify-tag version whatchanged worktree write-tree lfs);

sub add_item {
  my ($ctx, $it) = @_;
  if ($ctx->{infile}) { return add_possible($ctx, "script-calls-$it->{kind}", 'a script file runs: ' . $it->{summary}) }
  push @{$ctx->{r}{items}}, $it;
}
sub add_possible { my ($ctx, $kind, $summary) = @_; push @{$ctx->{r}{possible}}, {kind => $kind, summary => $summary} }

sub balanced {
  my ($sr, $open, $close) = @_;
  my $depth = 1; my $start = pos($$sr);
  while (pos($$sr) < length $$sr) {
    if ($$sr =~ /\G'[^']*'/gc) { next }
    if ($$sr =~ /\G"(?:[^"\\]|\\.)*"/gcs) { next }
    if ($$sr =~ /\G\\./gcs) { next }
    if ($$sr =~ /\G\Q$open\E/gc) { $depth++; next }
    if ($$sr =~ /\G\Q$close\E/gc) { $depth--; return substr($$sr, $start, pos($$sr) - $start - 1) if $depth == 0; next }
    $$sr =~ /\G./gcs;
  }
  return substr($$sr, $start);
}
sub ansi_c {
  my $s = shift;
  $s =~ s/\\x([0-9a-fA-F]{1,2})/chr(hex $1)/ge; $s =~ s/\\u([0-9a-fA-F]{1,4})/chr(hex $1)/ge; $s =~ s/\\U([0-9a-fA-F]{1,8})/(hex($1) <= 0x10FFFF ? chr(hex $1) : '')/ge; $s =~ s/\\([0-7]{1,3})/chr(oct $1)/ge;
  my %e = (n => "\n", t => "\t", r => "\r", a => "\a", b => "\b", e => "\e", f => "\f", v => "\x0b", "'" => "'", '"' => '"', '\\' => '\\', '?' => '?');
  $s =~ s/\\(.)/exists $e{$1} ? $e{$1} : "\\$1"/ge; return $s;
}
sub lex {
  my ($s) = @_;
  my (@cmds, @subs, @hd);
  my $cmd = {words => []}; my $word; my ($redir, $hstr) = (0, 0);
  my $endw = sub {
    return unless defined $word;
    if ($redir) { $cmd->{stdin_file} = $word if $redir == 2; $redir = 0 } elsif ($hstr) { $cmd->{herestring} = $word; $hstr = 0 } else { push @{$cmd->{words}}, $word }
    undef $word;
  };
  my $endc = sub { $endw->(); push @cmds, $cmd if @{$cmd->{words}}; $cmd = {words => []} };
  my $var = sub { my $n = shift; $n =~ s/^[#!]//; $n =~ s/[:\[\/%#^,~@].*$//s; return "\x02$n\x03" };
  pos($s) = 0; my $len = length $s;
  while (pos($s) < $len) {
    if ($s =~ /\G[ \t\r]+/gc) { $endw->(); next }
    if ($s =~ /\G\\\n/gc) { next }
    if ($s =~ /\G\n/gc) {
      $endw->();
      while (my $h = shift @hd) {
        my ($c, $delim, $strip) = @$h; my $body = '';
        while (pos($s) < $len && $s =~ /\G([^\n]*)(\n|\z)/gc) { my $line = $1; my $l2 = $line; $l2 =~ s/^\t+// if $strip; last if $l2 eq $delim; $body .= "$line\n" }
        $c->{heredoc} = ($c->{heredoc} // '') . $body;
      }
      $endc->(); next;
    }
    if ($s =~ /\G(?:&&|\|\|)/gc) { $endc->(); next }
    if (!defined $word && $s =~ /\G#[^\n]*/gc) { next }
    if ($s =~ /\G\d*<<(-?)[ \t]*(?:'([^']*)'|"([^"]*)"|\\?([^\s;&|<>()]+))/gc) { $endw->(); push @hd, [$cmd, $2 // $3 // $4, $1 eq '-']; next }
    if ($s =~ /\G\d*<<<[ \t]*/gc) { $endw->(); $hstr = 1; next }
    if ($s =~ /\G[<>]\(/gc) { push @subs, balanced(\$s, '(', ')'); $word = ($word // '') . "\x01P"; next }
    if ($s =~ /\G(\d+|&)?(>>|>&|<&|>\||<>|>|<)[ \t]*/gc) { my ($fd, $op) = ($1 // '', $2); $endw->(); $redir = ($op eq '<' && ($fd eq '' || $fd eq '0')) ? 2 : 1; next }
    if ($s =~ /\G(;;&?|;&|\|&|[|&;()])/gc) { my $op = $1; my $prev = $cmd; $endc->(); $cmd->{pipe} = $prev if $op eq '|' || $op eq '|&'; next }
    if ($s =~ /\G'([^']*)'?/gc) { $word = ($word // '') . $1; next }
    if ($s =~ /\G\$'((?:[^'\\]|\\.)*)'?/gcs) { $word = ($word // '') . ansi_c($1); next }
    if ($s =~ /\G\$\(\(/gc) { balanced(\$s, '(', ')'); $s =~ /\G\)/gc; $word = ($word // '') . "\x01A"; next }
    if ($s =~ /\G\$\(/gc) { push @subs, balanced(\$s, '(', ')'); $word = ($word // '') . "\x01C"; next }
    if ($s =~ /\G\x60((?:[^\x60\\]|\\.)*)\x60?/gcs) { (my $in = $1) =~ s/\\(.)/$1/g; push @subs, $in; $word = ($word // '') . "\x01C"; next }
    if ($s =~ /\G"/gc) {
      $word //= '';
      while (pos($s) < $len) {
        if ($s =~ /\G"/gc) { last }
        if ($s =~ /\G\\([\\"\$\x60\n])/gc) { $word .= $1 eq "\n" ? '' : $1; next }
        if ($s =~ /\G\$\(\(/gc) { balanced(\$s, '(', ')'); $s =~ /\G\)/gc; $word .= "\x01A"; next }
        if ($s =~ /\G\$\(/gc) { push @subs, balanced(\$s, '(', ')'); $word .= "\x01C"; next }
        if ($s =~ /\G\x60((?:[^\x60\\]|\\.)*)\x60?/gcs) { (my $in = $1) =~ s/\\(.)/$1/g; push @subs, $in; $word .= "\x01C"; next }
        if ($s =~ /\G\$\{([^}]*)\}/gc) { $word .= $var->($1); next }
        if ($s =~ /\G\$([A-Za-z_]\w*|[0-9@*#?\$!-])/gc) { $word .= $var->($1); next }
        if ($s =~ /\G([^"\\\$\x60]+|.)/gcs) { $word .= $1; next }
      }
      next;
    }
    if ($s =~ /\G\$\{([^}]*)\}/gc) { $word = ($word // '') . $var->($1); next }
    if ($s =~ /\G\$([A-Za-z_]\w*|[0-9@*#?\$!-])/gc) { $word = ($word // '') . $var->($1); next }
    if ($s =~ /\G\\(.)/gcs) { $word = ($word // '') . $1; next }
    if ($s =~ /\G([^\s'"\\\$\x60|&;()<>]+)/gc) { $word = ($word // '') . $1; next }
    $s =~ /\G(.)/gcs; $word = ($word // '') . $1;
  }
  $endc->();
  return (\@cmds, \@subs);
}
sub resolve {
  my ($w, $ctx) = @_; my $dyn = 0; my $ps = $ctx->{ps};   # PowerShell's variable names are read in lower case
  $w =~ s{\x02([^\x03]*)\x03}{ my $n = $ps ? lc $1 : $1; exists $ctx->{vars}{$n} ? $ctx->{vars}{$n} : $n eq ($ps ? 'home' : 'HOME') ? ($ENV{HOME} // '') : $n eq ($ps ? 'pwd' : 'PWD') ? $ctx->{cwd} : do { $dyn = 1; '' } }ge;
  $dyn = 1 if $w =~ s/\x01[A-Z]//g;
  $w =~ s{^~(?=/|$)}{$ENV{HOME} // '~'}e;
  return ($w, $dyn);
}
sub pipe_text {
  my ($p, $ctx) = @_; return undef unless $p;
  return $p->{heredoc} // $p->{herestring} if defined($p->{heredoc} // $p->{herestring});
  my @w = map { [resolve($_, $ctx)] } @{$p->{words}}; return undef unless @w;
  my $b = basename1($w[0][0]);
  return undef if grep { $_->[1] } @w;
  my @a = map { $_->[0] } @w[1 .. $#w];
  if ($b eq 'echo') { my $e = 0; while (@a && $a[0] =~ /\A-([neE]+)\z/) { $e = 1 if $1 =~ /e/; shift @a } my $t = join(' ', @a); $t =~ s/\\n/\n/g if $e; return $t }
  return printf_text(@a) // join(' ', @a) if $b eq 'printf';   # a format the guard does not follow: its words, as before
  return readable_text(abspath($w[-1][0], $ctx->{cwd})) if $b eq 'cat' && @w == 2;
  return undef;
}
sub printf_text {   # what printf prints when its format holds only %s, %% and plain text (\n and \t read as a newline and a tab); undef for any other format
  my ($f, @a) = @_; ($f, @a) = @a if defined $f && $f eq '--';
  return undef if !defined $f || $f eq '-v' || $f =~ /%(?![%s])/;
  my $t = '';
  while (1) { my $used = 0; (my $x = $f) =~ s{%([%s])}{$1 eq '%' ? '%' : do { $used++; @a ? shift(@a) : '' }}ge; $t .= $x; last unless $used && @a }   # the format is used again while words are left
  $t =~ s/\\n/\n/g; $t =~ s/\\t/\t/g; return $t;
}
sub secret_path {
  my $bn = basename1(shift // '');
  return ($bn =~ /^\.env(?:\.|$)/i || $bn =~ /\.(?:pfx|p12|jks|keystore|bks|pem|key|der|csv|tsv)$/i || $bn =~ /(?:^|[._-])(?:secrets?|credentials?)(?:[._-]|$)/i) ? 1 : 0;
}
sub readable_text { my $f = shift; return undef if !defined $f || secret_path($f) || !-f $f || -s _ > 1_048_576; my $t = slurp($f, 1_048_576); return (defined $t && $t !~ /\x00/) ? $t : undef }
sub stdin_file_text { my ($c, $ctx) = @_; return undef unless defined $c->{stdin_file}; my ($p, $dy) = resolve($c->{stdin_file}, $ctx); return undef if $dy; return readable_text(abspath($p, $ctx->{cwd})) }
sub pkg_script {
  my ($name, $ctx, $depth) = @_;
  my $d = $ctx->{cwd} // ''; my $pj;
  for (1 .. 20) { if (-f "$d/package.json") { $pj = "$d/package.json"; last } last unless $d =~ s{/[^/]+$}{} && length $d }
  return unless $pj;
  my $j = eval { $J->decode(slurp($pj, 2_000_000) // '') }; return unless ref $j eq 'HASH' && ref $j->{scripts} eq 'HASH';
  for my $n ("pre$name", $name, "post$name") { my $sc = $j->{scripts}{$n}; next unless defined $sc && !ref $sc; analyze_script($sc, {%$ctx, vars => {%{$ctx->{vars}}}, multi => {}, infile => 1}, $depth + 1) }
  return;
}
sub analyze_script {
  my ($s, $ctx, $depth) = @_;
  return if !defined $s || $depth > 6 || $ctx->{budget}-- <= 0;
  if (length($s) > 262_144) {   # byte limit on lexing: quote-heavy text takes more than linear time (L8)
    add_possible($ctx, 'large-command', 'a ' . int(length($s) / 1024) . ' KB command, too large to parse, that names a network tool') if !$ctx->{infile} && $s =~ /\b(?:curl|wget|gh|git|ssh|scp|rsync|sftp|nc|ncat|telnet|ftp|http|https|xh|aria2c|npx|npm|pnpm|yarn|pip3?|brew|docker|kubectl|aws|gcloud|az|claude)\b/;
    return;
  }
  my ($cmds, $subs) = lex($s);
  analyze_script($_, $ctx, $depth + 1) for @$subs;
  $ctx->{multi} //= {};   # the loop variables whose values are known, name => [values]
  my (%end, @open, @lp);   # %end: the first command of a loop => the command that ends it (done); @lp: the loops open at this command, [where it ends, what it bound]
  for my $i (0 .. $#$cmds) { my $k = loop_kw($cmds->[$i]); if ($k eq 'open') { push @open, $i } elsif ($k eq 'done' && @open) { $end{pop @open} = $i } }
  for my $i (0 .. $#$cmds) {
    my $c = $cmds->[$i];
    loop_unbind($ctx, pop @lp) while @lp && $lp[-1][0] <= $i;
    push @lp, [$end{$i}, loop_bind($c, $cmds->[$end{$i}], $ctx)] if defined $end{$i};
    my @raw = @{$c->{words}};
    my @mv = do { my %s; grep { !$s{$_}++ && $ctx->{multi}{$_} } map { /\x02([^\x03]*)\x03/g } @raw };   # loop variables whose values are known: the command is read once for each value (32 at most)
    my @cb = ([]);
    for my $n (@mv) { @cb = map { my $p = $_; map { [@$p, $_] } @{$ctx->{multi}{$n}} } @cb; splice(@cb, 32) if @cb > 32 }
    my $mre = join('|', map { quotemeta } @mv); my $w0;
    for my $vals (@cb) {
      local @{$ctx->{vars}}{@mv} = @$vals; local @{$ctx->{multi}}{@mv};
      my (@w, @d);
      for my $x (@raw) { my ($v, $dy) = resolve($x, $ctx); push @w, $v; push @d, ($dy || (@mv && $x =~ /\x02(?:$mre)\x03/)) ? 1 : 0 }   # a word that takes a loop value still counts as built at run time
      next if $ctx->{ps} && !ps_stmt(\@raw, \@w, \@d, $ctx);   # PowerShell: an assignment, or an expression that runs nothing
      while (@w && $w[0] =~ /^([A-Za-z_]\w*)=(.*)$/s) { $ctx->{xenv}{$1} = $d[0] ? undef : $2; if ($d[0]) { delete $ctx->{vars}{$1} } else { $ctx->{vars}{$1} = $2 } shift @w; shift @d }
      next unless @w;
      $w0 //= $w[0];
      exec_words(\@w, \@d, $c->{heredoc} // $c->{herestring} // stdin_file_text($c, $ctx) // pipe_text($c->{pipe}, $ctx), $ctx, $depth, $c->{pipe} ? 1 : 0);
    }
    $ctx->{prior} = 1 if defined $w0 && $w0 !~ m{^(?:.*/)?(?:cd|pushd|popd|export|unset)$};   # a command other than these ran ahead of the ones that follow: it may have written a file one of them reads
  }
  loop_unbind($ctx, pop @lp) while @lp;
}
sub loop_kw {   # 'open' for the first command of a for, select, while or until loop, 'done' for the command that ends one, '' for any other
  my @w = @{$_[0]{words}};
  shift @w while @w && $w[0] =~ /\A(?:do|then|else|elif|\{|!|time)\z/;
  return '' unless @w;
  return 'open' if $w[0] =~ /\A(?:for|select|while|until)\z/;
  return $w[0] eq 'done' ? 'done' : '';
}
sub loop_bind {   # at a loop's first command: a for loop's variable takes the words of its list, a while-read loop's the lines piped to it or given to its done, one at a time, when the guard can read them (32 at most); otherwise the variable is unknown inside the loop. Returns what loop_unbind needs
  my ($c, $dc, $ctx) = @_;
  my @w = @{$c->{words}};
  shift @w while @w && $w[0] =~ /\A(?:do|then|else|elif|\{|!|time)\z/;
  my $kw = shift(@w) // ''; my @b;   # [name, its values or undef]
  if ($kw eq 'for' || $kw eq 'select') {
    my $n = shift(@w) // '';
    if ($n =~ /\A[A-Za-z_]\w*\z/) {
      my $v;   # undef for select (the user picks) and for a for loop with no list (the script's arguments)
      if ($kw eq 'for' && @w && $w[0] eq 'in') {
        shift @w; $v = [];
        for my $x (@w) {
          my ($r, $dy) = resolve($x, $ctx);
          if ($dy || $x =~ /[*\[]/ || $x =~ /\{[^}]*(?:,|\.\.)[^}]*\}/) { $v = undef; last }   # a word built at run time, a file pattern or a brace list
          push @$v, ($x =~ /\x02/ ? split(' ', $r) : $r);   # a variable's value is split into words
        }
        $v = undef if $v && (!@$v || @$v > 32);
      }
      push @b, [$n, $v];
    }
  } elsif ($kw eq 'while') {
    shift @w while @w && $w[0] =~ /\A[A-Za-z_]\w*=/;   # IFS= and the like
    if (@w && $w[0] eq 'read') {
      shift @w; my ($raw, $ok) = (0, 1);
      while (@w && $w[0] =~ /\A-/) {
        my $o = shift @w; last if $o eq '--';
        if ($o =~ /\A-[rse]+\z/) { $raw = 1 if $o =~ /r/ } elsif ($o =~ /\A-[pt]\z/) { shift @w } else { $ok = 0 }   # -a, -d, -n, -N, -u: not one plain line per value
      }
      my @n = grep { /\A[A-Za-z_]\w*\z/ } @w; my $v;
      if ($ok && @n == 1) {   # several names split each line: not followed
        my $in;
        if ($c->{pipe}) { $in = pipe_text($c->{pipe}, $ctx) }
        elsif ($dc && defined $dc->{heredoc}) { $in = $dc->{heredoc} =~ /[\$\x60]/ ? undef : $dc->{heredoc} }
        elsif ($dc && defined $dc->{herestring}) { my ($r, $dy) = resolve($dc->{herestring}, $ctx); $in = $dy ? undef : $r }
        elsif ($dc) { $in = stdin_file_text($dc, $ctx) }
        if (defined $in && $in !~ /[\x01\x02]/) {
          $v = [];
          for my $l (split /\n/, $in) { $l =~ s/\\(.)/$1/g unless $raw; $l =~ s/\A[ \t]+//; $l =~ s/[ \t]+\z//; push @$v, $l if length $l }
          $v = undef if !@$v || @$v > 32;
        }
      }
      push @b, map { [$_, $v] } @n;
    }
  }
  my %prev;
  for my $p (@b) { my $n = $p->[0]; $prev{$n} = $ctx->{multi}{$n} unless exists $prev{$n}; delete $ctx->{vars}{$n}; if ($p->[1]) { $ctx->{multi}{$n} = $p->[1] } else { delete $ctx->{multi}{$n} } }
  return {kw => $kw, b => \@b, prev => \%prev};
}
sub loop_unbind {   # at the loop's end: a for loop's variable keeps its last value and a read variable is unknown; a loop of the same name around this one gets its values back
  my ($ctx, $e) = @_; my $r = $e->[1];
  for my $p (@{$r->{b}}) {
    my ($n, $v) = @$p;
    if (defined $r->{prev}{$n}) { $ctx->{multi}{$n} = $r->{prev}{$n} } else { delete $ctx->{multi}{$n} }
    if ($r->{kw} eq 'for' && $v) { $ctx->{vars}{$n} = $v->[-1] } else { delete $ctx->{vars}{$n} }
  }
}
sub abspath {   # the path from the folder $cwd when it is relative. On darwin and linux both are taken as given. On windows a path or a $cwd in Git Bash or Cygwin spelling (one leading /, no \: /d/x, /cygdrive/d/x, /usr/x) is kept as given, as before W1, so that a message quotes it as the command or the session gave it; any other spelling comes as cg_path_walk gives it (D:\x, D:/x and \\server\share\x are absolute), and D:x (relative to the drive's own folder) is taken from $cwd when $cwd is on that drive, else from the drive's root. To walk or cut the answer at its root, spell it with cg_path_walk first; to compare it, key it with cg_path_key (W1)
  my ($p, $cwd) = @_; my $os = cg_os(); my $sp = sub { my $x = shift; return (defined $x && $x =~ m{\A/(?!/)} && $x !~ /\\/) ? $x : cg_path_walk($x, $os) // $x };
  $p = $sp->($p); my $r = cg_path_root($p, $os); return $p if defined $r && length $r;
  $cwd = defined $cwd ? $sp->($cwd) : '.';
  if ($os eq 'windows' && $p =~ s{\A([A-Za-z]):}{}) { my $d = uc($1) . ':'; my $wc = cg_path_walk($cwd, $os) // $cwd; return ($wc =~ m{\A\Q$d\E/}i ? $wc =~ s{/+\z}{}r : $d) . "/$p" }
  return "$cwd/$p";
}
sub basename1 { my $p = shift // ''; $p =~ s{/+$}{}; $p =~ s{^.*/}{}; return $p }
sub take_opts {
  my ($w, $d, $with_arg) = @_;
  while (@$w && $w->[0] =~ /^-/ && $w->[0] ne '-') { my $o = shift @$w; shift @$d; last if $o eq '--'; if ($with_arg && $o =~ $with_arg && @$w) { shift @$w; shift @$d } }
}
sub exec_words {
  my ($wr, $dr, $stdin, $ctx, $depth, $piped) = @_;
  my @w = @$wr; my @d = @$dr;
  my $uns = sub { return ((grep { $_ } @d) || defined $stdin || $piped) ? 1 : 0 };   # 1 when a word of the command is built at run time or its input comes from a pipe, a here-document or a file: a listed script is then counted but never hinted as a repeat
  while (@w) {
    my $a0 = $w[0];
    if ($a0 =~ /^([A-Za-z_]\w*)=(.*)$/s) { $ctx->{xenv}{$1} = $d[0] ? undef : $2; if ($d[0]) { delete $ctx->{vars}{$1} } else { $ctx->{vars}{$1} = $2 } shift @w; shift @d; next }
    if ($d[0] && ($a0 eq '' || $a0 !~ m{^[\w./+-]+$})) {
      add_possible($ctx, 'dynamic-command', 'command name built at run time: ' . head(join(' ', @w))) unless $ctx->{infile};
      return;
    }
    my $b = basename1($a0);
    if ($ctx->{ps}) {   # PowerShell: a name in any case, with its module (Microsoft.PowerShell.Utility\) or .exe
      $b = lc $b; $b =~ s/\A.*\\//s; $b =~ s/\.exe\z//;
      return ps_web($PS_WEB{$b}, \@w, $ctx) if $PS_WEB{$b};
      return ps_bits(\@w, $ctx) if $b eq 'start-bitstransfer';
      if ($b eq 'iex' || $b eq 'invoke-expression') {   # Invoke-Expression runs its text as PowerShell: literal text is read as such, and text built at run time is a possible call (review G15-1)
        my @a = @w[1 .. $#w]; my @ad = @d[1 .. $#d];
        if (@a && $a[0] =~ /\A-c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?(?::(.*))?\z/is) { my $at = $1; shift @a; shift @ad; if (defined $at) { unshift @a, $at; unshift @ad, 0 } }   # -Command, also -Command:TEXT
        return unless @a;
        add_possible($ctx, 'dynamic-script', 'Invoke-Expression of text built at run time: ' . head(join(' ', @a))) if (grep { $_ } @ad) && !$ctx->{infile};
        return analyze_script(ps_text(join(' ', @a)), $ctx, $depth + 1);
      }
      return ps_web('Invoke-WebRequest', \@w, $ctx) if ($b eq 'curl' || $b eq 'wget') && $a0 !~ /\.exe\z/i && grep { /\A-([A-Za-z]{3,})(?::.*)?\z/s && defined ps_param($1, 1) } @w[1 .. $#w];   # Windows PowerShell's curl and wget aliases: a PowerShell parameter tells them from the programs
    }
    if ($b eq 'function') { shift @w; shift @d; shift @w; shift @d; next }
    if ($b =~ /^(?:if|then|else|elif|fi|do|done|while|until|!|\{|\}|\[\[|time|coproc|nohup|builtin|unbuffer|chronic|noglob|exec)$/) {
      shift @w; shift @d; take_opts(\@w, \@d, qr/^-a$/) if $b eq 'exec'; take_opts(\@w, \@d) if $b eq 'time'; next;
    }
    return if $LOCALCMD{$b};
    if ($b eq 'export') { shift @w; shift @d; for my $i (0 .. $#w) { $ctx->{xenv}{$1} = $d[$i] ? undef : $2 if $w[$i] =~ /^([A-Za-z_]\w*)=(.*)$/s } for my $i (0 .. $#w) { $ctx->{vars}{$1} = $2 if !$d[$i] && $w[$i] =~ /^([A-Za-z_]\w*)=(.*)$/s } return }
    if ($b eq 'command') { shift @w; shift @d; if (@w && $w[0] =~ /^-[pvV]+$/) { my $o = shift @w; shift @d; return if $o =~ /[vV]/ } next }
    if ($b eq 'env') { shift @w; shift @d;
      while (@w && ($w[0] =~ /^-/ || $w[0] =~ /^[A-Za-z_]\w*=/)) {
        my $o = shift @w; my $od = shift @d; $ctx->{xenv}{$1} = $od ? undef : $2 if $o =~ /^([A-Za-z_]\w*)=(.*)$/s;
        if ($o =~ /^(?:-S|--split-string)(?:=(.*))?$/s) { my $str = defined $1 ? $1 : (shift(@w) // ''); shift @d unless defined $1; return analyze_script(join(' ', $str, @w), $ctx, $depth + 1) }
        if ($o =~ /^(?:-C|--chdir)$/ || $o =~ /^(?:-C(.+)|--chdir=(.+))$/s) {   # env -C DIR runs the command in DIR (review G22-1)
          my ($dir, $dd) = defined $1 ? ($1, $od) : defined $2 ? ($2, $od) : (shift(@w), shift(@d));
          $ctx = {%$ctx, cwd => abspath($dir, $ctx->{cwd})} if defined $dir && length $dir && !$dd;
          next;
        }
        if ($o =~ /^-(?:u|P)$|^--unset$/) { shift @w; shift @d }
      } next }
    if ($b =~ /^(?:nice|renice)$/) { shift @w; shift @d; take_opts(\@w, \@d, qr/^-n$/); next }
    if ($b =~ /^g?timeout$/) { shift @w; shift @d; take_opts(\@w, \@d, qr/^-(?:s|k)$|^--(?:signal|kill-after)$/); shift @w; shift @d; next }
    if ($b eq 'stdbuf') { shift @w; shift @d; take_opts(\@w, \@d, qr/^-[ioe]$/); next }
    if ($b =~ /^(?:sudo|doas)$/) { shift @w; shift @d; take_opts(\@w, \@d, qr/^-[ugCDhprtUT]$/); next }
    if ($b eq 'caffeinate') { shift @w; shift @d; take_opts(\@w, \@d, qr/^-[tw]$/); next }
    if ($b eq 'arch') { shift @w; shift @d; take_opts(\@w, \@d, qr/^-(?:e|arch)$/); next }
    if ($b eq 'xcrun') { shift @w; shift @d; take_opts(\@w, \@d, qr/^--(?:sdk|toolchain)$/); next }
    if ($b =~ /^(?:flock|lockf)$/) { shift @w; shift @d; take_opts(\@w, \@d, qr/^-[wt]$/); shift @w; shift @d; next }
    if ($b eq 'script') { shift @w; shift @d; take_opts(\@w, \@d, qr/^-[tFT]$/); shift @w; shift @d; next }
    if ($b eq 'watch') { shift @w; shift @d; take_opts(\@w, \@d, qr/^-[nd]$|^--interval$/); return analyze_script(join(' ', @w), $ctx, $depth + 1) }
    if ($b eq 'xargs') {   # the program xargs runs, given the words it reads (a run per line with -I, per group with -n or -L), when the guard can read them; else the program alone
      shift @w; shift @d; my ($rep, $per, $af, $sep);
      while (@w && $w[0] =~ /\A-./s) {
        my $o = shift @w; shift @d; last if $o eq '--';
        my $val = sub { my $x = shift; return $x if defined $x && length $x; shift @d; return shift(@w) // '' };   # an option's value: attached, or the next word
        if ($o =~ /\A-([IJ])(.*)\z/s) { $rep = $val->($2) }
        elsif ($o =~ /\A-i(.*)\z/s) { $rep = length $1 ? $1 : '{}' }
        elsif ($o =~ /\A--replace(?:=(.*))?\z/s) { $rep = (defined $1 && length $1) ? $1 : '{}' }
        elsif ($o =~ /\A-([nL])(.*)\z/s) { $per = $val->($2) }
        elsif ($o =~ /\A-l(\d*)\z/) { $per = length $1 ? $1 : 1 }
        elsif ($o =~ /\A--max-(?:args|lines)(?:=(.*))?\z/s) { $per = $val->($1) }
        elsif ($o =~ /\A-a(.*)\z/s || $o =~ /\A--arg-file(?:=(.*))?\z/s) { $af = $val->($1) }
        elsif ($o =~ /\A-d(.*)\z/s || $o =~ /\A--delimiter(?:=(.*))?\z/s) { $sep = $val->($1) }
        elsif ($o =~ /\A(?:-0|--null)\z/) { $sep = "\0" }
        elsif ($o =~ /\A-[PsERS](.*)\z/s) { $val->($1) }
        elsif ($o =~ /\A--(?:max-procs|max-chars|eof|process-slot-var)\z/) { $val->(undef) }
      }
      return unless @w;
      my $in = defined $af ? readable_text(abspath($af, $ctx->{cwd})) : $stdin;
      my @it;
      if (defined $in && $in !~ /[\x01\x02]/) {
        if (defined $rep) { @it = grep { length } map { s/\A[ \t]+//r } split /\n/, $in }
        elsif (defined $sep) { my $sp = $sep eq '\n' ? "\n" : $sep eq '\t' ? "\t" : $sep eq '\0' ? "\0" : substr($sep, 0, 1); @it = grep { length } split /\Q$sp\E/, $in }
        else { @it = map { /\A(['"])(.*)\1\z/s ? $2 : $_ } split ' ', $in }
      }
      next unless @it;
      my @runs;   # each run as [word, built at run time] pairs
      if (defined $rep && length $rep) { for my $x (@it) { push @runs, [map { [$w[$_] =~ s/\Q$rep\E/$x/gr, (index($w[$_], $rep) >= 0 ? 1 : $d[$_])] } 0 .. $#w] } }
      elsif (defined $per && $per =~ /\A\d+\z/ && $per > 0) { my @x = @it; while (@x) { push @runs, [(map { [$w[$_], $d[$_]] } 0 .. $#w), map { [$_, 1] } splice(@x, 0, $per)] } }
      else { push @runs, [(map { [$w[$_], $d[$_]] } 0 .. $#w), map { [$_, 1] } @it] }
      splice(@runs, 32) if @runs > 32;
      exec_words([map { $_->[0] } @$_], [map { $_->[1] } @$_], undef, $ctx, $depth + 1, 1) for @runs;
      return;
    }
    if (my $wt = $CFG_WRAP{$b}) { shift @w; shift @d; take_opts(\@w, \@d, $wt->[0]); for (1 .. $wt->[1]) { shift @w; shift @d } next }   # any other wrapper the settings rule looks through (setsid, taskpolicy, sandbox-exec, ionice): its options go, with the values its table names, and the program it runs is judged
    if ($b eq 'parallel') { shift @w; shift @d; take_opts(\@w, \@d, qr/^-[jSI]$/); my @c; while (@w && $w[0] ne ':::') { push @c, shift @w } return analyze_script(join(' ', @c), $ctx, $depth + 1) }
    if ($b eq 'find') {
      for (my $i = 1; $i <= $#w; $i++) {
        next unless $w[$i] =~ /^-(?:exec|execdir|ok|okdir)$/;
        my (@c, @cd); $i++;
        while ($i <= $#w && $w[$i] !~ /^(?:;|\+)$/) { push @c, $w[$i]; push @cd, $d[$i]; $i++ }
        exec_words(\@c, \@cd, undef, $ctx, $depth + 1) if @c;
      }
      return;
    }
    if ($b =~ /\A(?:pwsh(?:-preview)?|powershell)(?:\.exe)?\z/i) { return ps_host(\@w, \@d, $stdin, $ctx, $depth, $uns->()) }
    if (basename1($a0 =~ tr{\\}{/}r) =~ /\Acmd(?:\.exe)?\z/i) { return cmd_host(\@w, \@d, $stdin, $ctx, $depth) }   # cmd.exe (W7)
    if ($SHELL{$b}) {
      local $ctx->{ps} = 0;   # a shell started from PowerShell reads sh
      shift @w; shift @d; my $chk = 0;   # $chk: -n, the shell only parses the script
      while (@w && $w[0] =~ /^[-+]/) {
        my $o = shift @w; shift @d; $chk = 1 if $o =~ /^-[a-zA-Z]*n[a-zA-Z]*$/;
        if ($o =~ /^-[a-zA-Z]*c[a-zA-Z]*$/) { add_possible($ctx, 'dynamic-script', "$b -c with a script built at run time: " . head(join(' ', @w))) if $d[0] && !$ctx->{infile}; return analyze_script($w[0] // '', $ctx, $depth + 1) }
        if ($o =~ /^-[a-zA-Z]*s/) { return defined $stdin ? analyze_script($stdin, $ctx, $depth + 1) : ($ctx->{infile} ? undef : add_possible($ctx, 'shell-stdin', "$b reads its script from stdin")) }
        if ($o eq '-o' && @w) { shift @w; shift @d }
      }
      return analyze_file($w[0], $ctx, $depth, 0, 'sh', ($chk ? undef : [@w[1 .. $#w]]), $uns->()) if @w;
      return analyze_script($stdin, $ctx, $depth + 1) if defined $stdin;
      return $ctx->{infile} ? undef : add_possible($ctx, 'shell-stdin', "$b reads its script from stdin (a pipe)");
    }
    if ($b eq 'eval') { shift @w; shift @d; add_possible($ctx, 'dynamic-script', 'eval of text built at run time: ' . head(join(' ', @w))) if (grep { $_ } @d) && !$ctx->{infile}; return analyze_script(join(' ', @w), $ctx, $depth + 1) }
    if ($b eq 'source' || $b eq '.') { return analyze_file($w[1], $ctx, $depth, 0, 'sh', [@w[2 .. $#w]], $uns->()) }
    if ($b eq 'trap') { return analyze_script($w[1], $ctx, $depth + 1) }
    if ($b eq 'cd' || $b eq 'pushd') { my $t = $w[1]; if (defined $t && !$d[1] && $t !~ /^-/) { $ctx->{cwd} = abspath($t, $ctx->{cwd}) } return }
    if ($b eq 'git') { return git_cmd(\@w, \@d, $ctx, $depth) }
    if ($b eq 'gh') { return gh_cmd(\@w, $ctx) }
    if ($b eq 'claude') { return add_item($ctx, {kind => 'claude-cli', key => 'claude ' . join(' ', @w[1 .. $#w]), summary => head(join(' ', @w)), nodedupe => 1}) if grep { /^(?:-p|--print|update|install|mcp)$/ } @w; return }
    if ($NETCMD{$b}) { return net_cmd($b, \@w, $ctx) }
    if ($b =~ /^(?:ssh|mosh|autossh|sshpass)$/) { return if grep { /^-[VGQ]$/ } @w; return add_item($ctx, {kind => 'ssh', key => join(' ', @w), summary => head(join(' ', @w))}) }
    if ($b =~ /^(?:scp|sftp|rsync)$/) { return add_item($ctx, {kind => $b, key => join(' ', @w), summary => head(join(' ', @w))}) if grep { m{^[\w.-]+\@[\w.-]+:|^[\w.-]+:(?!//)|^rsync://|::} } @w[1 .. $#w]; return }
    if ($b eq 'openssl') { return add_item($ctx, {kind => 'openssl', key => join(' ', @w), summary => head(join(' ', @w))}) if ($w[1] // '') =~ /^(?:s_client|s_time|ocsp)$/; return }
    if ($b eq 'open') { my @u = grep { m{^https?://}i } @w; return add_item($ctx, {kind => 'open-url', key => "open @u", summary => head(join(' ', @w)), nodedupe => 1}) if @u; return }
    if ($CLOUD{$b}) { return if !defined $w[1] || $w[1] =~ /^(?:--version|-v|version|--help|-h|help|completion)$/; return add_item($ctx, {kind => 'cloud-cli', key => join(' ', @w), summary => head(join(' ', @w))}) }
    if ($b =~ /^(?:npm|pnpm|yarn|bun)$/ && @w > 1) {
      my @a = @w[1 .. $#w]; my $name;
      if ($a[0] =~ /^(?:run|run-script)$/) { ($name) = grep { !/^-/ } @a[1 .. $#a] }
      elsif ($b eq 'npm' && $a[0] =~ /^(?:test|t|start|stop|restart)$/) { $name = $a[0] eq 't' ? 'test' : $a[0] }
      elsif ($b ne 'npm' && $a[0] !~ /^-/ && !pkg_net($b, \@w)) { $name = $a[0] }
      return pkg_script($name, $ctx, $depth) if defined $name;
    }
    if ($b =~ /^(?:mvn|mvnw|gradle|gradlew|sbt|lein|bazel|bazelisk)$/) { return if grep { /^(?:-o|--offline|-v|--version|-h|--help)$/ } @w; return $ctx->{infile} ? undef : add_possible($ctx, 'build-tool', head(join(' ', @w)) . ' (may download dependencies)') }
    if ($b eq 'xcodebuild' || ($b eq 'swift' && ($w[1] // '') =~ /^(?:build|package|test|run)$/) || ($b eq 'go' && ($w[1] // '') =~ /^(?:build|test|run|vet)$/)) { return $ctx->{infile} ? undef : add_possible($ctx, 'build-tool', head(join(' ', @w)) . ' (may download dependencies)') }
    if ($b =~ /^g?make$/) { return make_target(\@w, $ctx, $depth) }
    if (my $k = pkg_net($b, \@w)) { return add_item($ctx, {kind => $k, key => join(' ', @w) . ' @ ' . $ctx->{cwd}, summary => head(join(' ', @w)), nodedupe => ($k eq 'pkg-exec' ? 1 : 0)}) }
    if ($b eq 'docker' || $b eq 'podman') { my $s = $w[1] // ''; return add_item($ctx, {kind => 'docker', key => join(' ', @w), summary => head(join(' ', @w))}) if $s =~ /^(?:pull|push|login|search)$/; add_possible($ctx, 'docker', head(join(' ', @w)) . ' (may pull images)') if $s =~ /^(?:run|build|compose|buildx)$/; return }
    if ($b eq 'perl' && @w > 4 && $w[1] eq '-e' && $w[2] =~ /\A\s*alarm\s*\(?\s*shift(?:\s+\@ARGV)?\s*\)?\s*;\s*exec\s*\(?\s*\@ARGV\s*\)?\s*;?\s*\z/) { splice(@w, 0, 4); splice(@d, 0, 4); next }   # perl -e 'alarm shift; exec @ARGV' SECONDS COMMAND: a timeout where there is no timeout command (a Mac); the command is what runs
    if ($INTERP{$b} || $b =~ /^python\d(?:\.\d+)?$/) { return interp_cmd($b, \@w, $stdin, $ctx, $depth, $uns->()) }
    if ($a0 =~ m{/}) {
      my $f = abspath($a0, $ctx->{cwd});
      if (-l $f) { my $t = readlink($f) // ''; my $tb = basename1($t); if (length $tb && $tb ne $b && ($NETCMD{$tb} || $CLOUD{$tb} || $tb =~ /^(?:gh|git|ssh|scp|rsync)$/)) { $w[0] = $t; next } }
      return analyze_file($a0, $ctx, $depth, 1, undef, [@w[1 .. $#w]], $uns->());
    }
    return;
  }
}
sub make_target {
  my ($w, $ctx, $depth) = @_; my @a = @$w[1 .. $#$w]; my ($dir, $mf) = ($ctx->{cwd}, undef); my @targets;
  while (@a) { my $o = shift @a; if ($o eq '-C') { $dir = abspath(shift(@a) // '.', $dir); next } if ($o =~ /^(?:-f|--file)$/) { $mf = shift @a; next } next if $o =~ /^-/ || $o =~ /=/; push @targets, $o }
  $mf = defined $mf ? abspath($mf, $dir) : (grep { -f $_ } map { "$dir/$_" } qw(GNUmakefile makefile Makefile))[0];
  my $t = readable_text($mf) // return;
  my (%rec, $first, $cur);
  for my $l (split /\n/, $t) {
    if ($l =~ /^([A-Za-z0-9_.\/%-][^:=\s]*(?:[ \t]+[^:=\s]+)*)[ \t]*::?(?!=)/) { my @n = split ' ', $1; $cur = \@n; $first //= $n[0] unless $n[0] =~ /^\./; next }
    if ($l =~ /^\t(.*)$/ && $cur) { (my $c = $1) =~ s/^[@+-]+//; push @{$rec{$_}}, $c for @$cur; next }
    $cur = undef if $l =~ /\S/ && $l !~ /^\s*#/;
  }
  @targets = ($first) if !@targets && defined $first;
  for my $tg (@targets) { analyze_script($_, {%$ctx, cwd => $dir, vars => {%{$ctx->{vars}}}, multi => {}, infile => 1}, $depth + 1) for @{$rec{$tg} || []} }
  return;
}
sub npm_offline {   # 1 when npm runs with the bare flag --offline, which stops npm itself from using the network (the last of --offline, --no-offline and --offline=VALUE wins; words after -- are not npm's; --prefer-offline is another flag and still counts). A package's own lifecycle scripts are not covered by it.
  my ($w) = @_; my $off = 0;
  for my $x (@$w[1 .. $#$w]) { last if $x eq '--'; if ($x eq '--offline') { $off = 1 } elsif ($x eq '--no-offline' || $x =~ /^--offline=/) { $off = 0 } }
  return $off;
}
sub pkg_net {
  my ($b, $w) = @_; my $s = $w->[1] // ''; my $s2 = $w->[2] // '';
  return 'pkg-exec' if $b =~ /^(?:npx|bunx|pnpx|uvx)$/;
  return 'pkg' if $b =~ /^(?:npm|pnpm|yarn|bun)$/ && $s =~ /^(?:install|i|ci|add|update|up|upgrade|outdated|view|info|show|v|search|publish|login|logout|whoami|audit|create|dlx|unpublish|deprecate|dist-tag|owner|access|ping|x)$/ && !($b eq 'npm' && npm_offline($w));
  return 'pkg' if $b eq 'yarn' && $s eq '';
  return 'pkg' if $b =~ /^pip\d?(?:\.\d+)?$/ && $s =~ /^(?:install|download|search|index)$/ && !grep { $_ eq '--no-index' } @$w;
  return 'pkg' if $b eq 'uv' && ($s =~ /^(?:add|sync|lock)$/ || ($s =~ /^(?:pip|tool|python)$/ && $s2 =~ /^(?:install|compile|upgrade)$/));
  return 'pkg' if $b =~ /^(?:poetry|pipx)$/ && $s =~ /^(?:install|add|update|lock|publish|search|run|upgrade|inject)$/;
  return 'pkg' if $b =~ /^(?:gem|bundle|bundler)$/ && $s =~ /^(?:install|update|fetch|search|push|outdated)$/;
  return 'pkg' if $b eq 'cargo' && $s =~ /^(?:install|fetch|update|search|publish|add)$/;
  return 'pkg' if $b eq 'go' && ($s =~ /^(?:get|install)$/ || ($s eq 'mod' && $s2 =~ /^(?:download|tidy)$/));
  return 'pkg' if $b eq 'brew' && $s =~ /^(?:install|reinstall|upgrade|update|fetch|search|tap|bundle)$/;
  return 'pkg' if $b =~ /^(?:port|mas|softwareupdate|apt|apt-get|yum|dnf|apk)$/ && $s =~ /^(?:install|update|upgrade|selfupdate|search|-i|--install|-l|--list)$/;
  return 'pkg' if $b eq 'pod' && $s =~ /^(?:install|update|repo|search|trunk|outdated)$/;
  return 'pkg' if $b =~ /^(?:flutter|dart)$/ && (($s eq 'pub' && $s2 =~ /^(?:get|upgrade|add|outdated|downgrade|publish|cache)$/) || ($b eq 'flutter' && $s =~ /^(?:upgrade|precache|downgrade)$/));
  return undef;
}
my $NET_API = qr/\b(?:urllib|urlopen|requests\.(?:get|post|put|patch|delete|head|request|Session)|import\s+requests|http\.client|httpx|aiohttp|socket\.(?:socket|create_connection)|ftplib|smtplib|paramiko|websocket|fetch\s*\(|XMLHttpRequest|require\(\s*['"](?:https?|net|tls|dgram|axios|node-fetch|undici|got|ws|request)['"]\s*\)|from\s+['"](?:https?|node:https?|net|axios|node-fetch|undici|got|ws)['"]|Net::HTTP|open-uri|URI\.open|Faraday|HTTParty|RestClient|TCPSocket|LWP::|HTTP::Tiny|IO::Socket::(?:INET|IP|SSL)|WWW::Mechanize|URLSession|NSURLSession|NSURLRequest|NSURLConnection|curl_easy|Invoke-WebRequest|Invoke-RestMethod|do shell script|open location)/;
# dig and nslookup do nothing but ask a name server, so a script that names one as a command is noted. host is left out on purpose: it is an everyday word in code that makes no call (['host', 'port'], "host",).
my $NET_CMD_IN_CODE = qr/(?:\b(?:system|exec|spawn|execSync|spawnSync|popen|run|call|check_output|check_call|Popen|execFile|execFileSync)\s*\(\s*\[?\s*['"]|qx\(|\x60)\s*(?:\/\S*\/)?(?:gh|curl|wget|ssh|scp|nc|dig|nslookup)\b|['"]git['"]\s*,\s*['"](?:fetch|clone|pull|push|ls-remote)['"]|['"](?:gh|curl|wget|dig|nslookup)['"]\s*,/;
sub code_scan {
  my ($code, $what, $ctx, $extra) = @_;
  return unless defined $code;
  if ($code =~ /do shell script\s+"((?:[^"\\]|\\.)*)"/) { analyze_script($1, $ctx, 3) }
  my $all = defined $extra ? "$extra\n$code" : $code;
  if ($all =~ /($NET_API)/) { return add_possible($ctx, 'script-network', "$what uses $1") }
  if ($all =~ /($NET_CMD_IN_CODE)/) { (my $m = $1) =~ s/\s+/ /g; return add_possible($ctx, 'script-runs-network-command', "$what runs: " . head($m)) }
  return;   # a script that only mentions a URL is not recorded: a mention is not a call (the heuristic kind script-url is gone)
}
my %INLINE = (python => qr/^-c$/, node => qr/^(?:-e|-p|--eval|--print)$/, ruby => qr/^-e$/, perl => qr/^-[a-zA-Z]*[eE]$/, php => qr/^-r$/,
  osascript => qr/^-e$/, lua => qr/^-e$/, Rscript => qr/^-e$/, groovy => qr/^-e$/, tclsh => qr/^$/, swift => qr/^-e$/, kotlin => qr/^-e$/, deno => qr/^$/);
my %ARGOPT = (python => qr/^-[WXQ]$/, node => qr/^(?:-r|--require|--import|--loader|-C|--conditions|--env-file|--input-type)$/, ruby => qr/^-[IrCE]$/,
  perl => qr/^-[Ix]$/, php => qr/^-[dcz]$/, osascript => qr/^-[ls]$/, lua => qr/^-l$/);
my %SYNTAXOPT = (node => qr/^(?:-c|--check)$/, perl => qr/^-[acnpsStTuUwWXl]*c[acnpsStTuUwWXl]*$/, ruby => qr/^-c$/, php => qr/^-l$/);   # the option with which the interpreter only checks the syntax of a script and does not run it
sub interp_cmd {
  my ($b, $w, $stdin, $ctx, $depth, $unsure) = @_;
  my @w = @$w; shift @w;
  (my $fam = $b) =~ s/^(?:python\d?(?:\.\d+)?|pypy\d?)$/python/; $fam = 'node' if $fam eq 'nodejs';
  if ($fam eq 'python' && grep { $_ eq '-m' } @w) {
    my ($i) = grep { $w[$_] eq '-m' } 0 .. $#w; my $m = $w[$i + 1] // '';
    return add_item($ctx, {kind => 'pkg', key => "$b -m " . join(' ', @w[$i + 1 .. $#w]) . " @ $ctx->{cwd}", summary => head(join(' ', $b, @w))}) if $m eq 'pip' && ($w[$i + 2] // '') =~ /^(?:install|download)$/;
    return;
  }
  return add_item($ctx, {kind => 'deno-remote', key => "deno @w", summary => head(join(' ', $b, @w))}) if $b eq 'deno' && grep { m{^https?://} } @w;
  my $inl = $INLINE{$fam} // qr/^-[ce]$/; my $argo = $ARGOPT{$fam} // qr/^$/;
  my (@opts, @code);
  for (my $i = 0; $i <= $#w; $i++) {
    my $o = $w[$i];
    if ($o =~ $inl && length $o) { push @code, $w[++$i] // ''; next }
    if ($o eq '--') { $i++; return code_scan(join("\n", @code), "$b inline code", $ctx, join(' ', @opts)) if @code; return analyze_file($w[$i], $ctx, $depth, 0, $fam, (($SYNTAXOPT{$fam} && grep { $_ =~ $SYNTAXOPT{$fam} } @opts) ? undef : [@w[$i + 1 .. $#w]]), $unsure) if defined $w[$i]; last }
    if ($o =~ /^-/ && $o ne '-') { push @opts, $o; if ($o =~ $argo && $i < $#w) { push @opts, $w[++$i] } next }
    last if @code;
    return analyze_file($o, $ctx, $depth, 0, $fam, (($SYNTAXOPT{$fam} && grep { $_ =~ $SYNTAXOPT{$fam} } @opts) ? undef : [@w[$i + 1 .. $#w]]), $unsure) if $o ne '-';
    last;
  }
  return code_scan(join("\n", @code), "$b inline code", $ctx, join(' ', @opts)) if @code;
  return code_scan($stdin, "$b code from stdin", $ctx, join(' ', @opts)) if defined $stdin;
  return;
}
# ---------- listed scripts: a run of a script named in GUARD_DIR/external-tools is an external call ----------
# The guard can't see into a script that makes calls for you (a wrapper around dig or gh, a database client, an HTTP API), so by itself it can only suspect one (a note in the ledger).
# The list says which scripts those are. One line each:   KIND PATH [state|content|write] [files=N,N] [env=NAME,NAME]   (a # starts a comment; PATH is absolute or starts with ~/)
# A run of a listed script is then a real call, like gh or curl: the ledger records it, the External calls check counts it, and an exact repeat gets the repeat hint. The file sits in the
# guard folder, so a change to it needs the same approval as any guard file. Nothing in the guard names a script: the list is the user's.
my ($XT_DONE, @XT);
sub xt_report {   # list lines the guard could not use go to errors.log, and the same set is not written again on the same day
  my @m = @_; return unless @m;
  my $mark = strftime('%Y%m%d', gmtime(now())) . ' ' . sha1_hex(join("\n", @m));
  my $d = "$O{state}/log"; mkp($d); my $mk = "$d/external-tools-errors";
  return if (slurp($mk, 256) // '') eq $mark;
  if (open my $fh, '>', $mk) { print $fh $mark; close $fh }
  note_error('external-tools list, left out: ' . clip(join('; ', @m), 600));
}
sub ext_tools {   # the usable lines of GUARD_DIR/external-tools, read once per process: {kind, path, class, files, env, dev, ino}. No file lists nothing; a path that is no file now (a script not written yet) is skipped without a word; a line or an option that can't be read is logged and left out
  return @XT if $XT_DONE; $XT_DONE = 1;
  my $t = slurp("$O{guard_dir}/external-tools", 262_144); return unless defined $t && length $t;
  my (@err, %seen); my $n = 0;
  for my $l (split /\n/, $t) {
    last if ++$n > 1000 || @XT >= 200;
    (my $c = $l) =~ s/\r\z//; $c =~ s/(?:\A|\s)#.*\z//s;
    my ($kind, $path, @opt) = split ' ', $c; next unless defined $kind;
    if ($kind !~ /\A[A-Za-z0-9][A-Za-z0-9._-]{0,31}\z/) { push @err, "line $n: '" . clip($kind, 40) . "' is not a kind (letters, digits, . _ -)"; next }
    if (!defined $path || $path !~ m{\A(?:/|~/)\S+\z}) { push @err, "line $n: no path (absolute, or starting with ~/)"; next }
    my %e = (kind => $kind, class => 'content', files => [], env => []);
    for my $o (@opt) {
      if ($o =~ /\A(state|content|write)\z/) { $e{class} = $1 }
      elsif ($o =~ /\Afiles=([1-9]\d?(?:,[1-9]\d?){0,7})\z/) { my $v = $1; $e{files} = [split /,/, $v] }
      elsif ($o =~ /\Aenv=([A-Za-z_]\w{0,63}(?:,[A-Za-z_]\w{0,63}){0,15})\z/) { my $v = $1; $e{env} = [split /,/, $v] }
      else { push @err, "line $n: '" . clip($o, 40) . "' is not an option (state, content, write, files=N,N, env=NAME,NAME), ignored" }
    }
    (my $p = $path) =~ s{\A~/}{($ENV{HOME} // '') . '/'}e;
    my @s = stat($p); next unless @s && -f _;
    next if $seen{"$s[0]:$s[1]"}++;   # a script listed twice counts by its first line
    push @XT, {%e, path => $p, dev => $s[0], ino => $s[1]};
  }
  xt_report(@err);
  return @XT;
}
sub ext_match {   # the listed tool this script file is, or undef. The file is told by device and inode, so a symlink to it, another spelling of its path or another letter case finds it; a copy of it does not
  my $f = shift; my @t = ext_tools(); return undef unless @t;
  my @s = stat($f); return undef unless @s;
  for my $e (@t) { return $e if $e->{dev} == $s[0] && $e->{ino} == $s[1] }
  return undef;
}
sub ext_show { my $f = shift; my $h = $ENV{HOME} // ''; $h =~ s{/+\z}{}; return (length $h && index($f, "$h/") == 0) ? '~' . substr($f, length $h) : $f }   # the script as a message names it: ~/... when it is under the home folder
sub ext_item {   # one run of a listed script: a real call (a note when the run is inside a script file, as for any call), or nothing when it only asks for usage
  my ($e, $f, $args, $unsure, $ctx) = @_; my @a = @{ref $args eq 'ARRAY' ? $args : []};
  return if grep { /\A(?:--help|-h|--version)\z/ } @a;   # prints usage only, as for the built-in network commands
  my $it = {kind => $e->{kind}, summary => head(join(' ', ext_show($f), @a)), save => 0, state => ($e->{class} eq 'state' ? 1 : 0), mutation => ($e->{class} eq 'write' ? 1 : 0)};   # the output is never saved: it is not a GitHub call, and a script's output can hold anything
  return add_item($ctx, $it) if $ctx->{infile};
  my $nod = ($e->{class} eq 'write' || $unsure) ? 1 : 0;   # a write is counted and never hinted, as git push is; so is a run whose words or input can't be read from the command
  my (@ka, @env); @ka = @a;
  $nod = 1 if @{$e->{files}} && $ctx->{prior};   # a command ahead of it in the same line may write the file it reads, so the file as it is now is not what it will read
  for my $n (@{$e->{files}}) {   # the files this run reads are told by content, not by name: the same command line on changed files is another call, and the same content under another name is the same call
    my $w = $a[$n - 1]; next unless defined $w && length $w;
    my $af = abspath($w, $ctx->{cwd});
    if (!-e $af) { $ka[$n - 1] = "absent:$af" } elsif (-d _) { $ka[$n - 1] = "dir:$af" }
    else { my $x = readable_text($af); if (defined $x) { $ka[$n - 1] = 'file:' . sha1_hex($x) } else { $nod = 1 } }   # a secret-named, binary or large file is not opened: the run can't be judged
  }
  for my $nm (sort @{$e->{env}}) {   # variables the run reads, told by value: a value goes into the key as a hash and nowhere else
    if (!exists $ctx->{xenv}{$nm}) { push @env, "$nm=unset" } elsif (!defined $ctx->{xenv}{$nm}) { $nod = 1 } else { push @env, "$nm=" . sha1_hex($ctx->{xenv}{$nm}) }
  }
  @$it{qw(key nodedupe)} = (join(' ', 'tool', $e->{kind}, $e->{path}, @ka) . ' | ' . join(' ', @env), $nod);
  return add_item($ctx, $it);
}
sub analyze_file {
  my ($p, $ctx, $depth, $exec, $interp, $args, $unsure) = @_;   # $args: the words after the script, or undef when the interpreter only checks its syntax (node --check, bash -n); $unsure: 1 when a word of the command is built at run time or its input is piped, so a listed script's repeat can't be judged
  return unless defined $p && length $p;
  my $f = abspath($p, $ctx->{cwd});
  return if secret_path($f);
  return unless -f $f;
  my $size = -s _;
  if (ref $args eq 'ARRAY') {   # a run of the script (undef: the interpreter only checks its syntax): a script on the list is a call, so it is not scanned; a failure here only logs, and the file is then scanned as before
    my $e = eval { ext_match($f) };
    if (my $err = $@) { note_error('external-tools: ' . clip($err, 200)) }
    elsif ($e) { return if eval { ext_item($e, $f, $args, $unsure, $ctx); 1 }; note_error('external-tools: ' . clip($@, 200)) }
  }
  return add_possible($ctx, 'large-script', "runs $p (not scanned: " . int($size / 1024) . ' KB)') if $size > 1_048_576 && !$ctx->{infile};
  my $t = slurp($f, 1_048_576) // ''; return if $t =~ /\x00/;
  my $lang = $interp // '';
  if (!$lang) {
    if ($t =~ /^#!\s*(\S+)(?:[ \t]+(.*))?/) { my ($i1, $rest) = ($1, $2 // ''); $lang = basename1($i1); if ($lang eq 'env') { ($lang) = grep { !/^-/ && !/=/ } split ' ', $rest; $lang //= 'sh' } }
    else { $lang = $f =~ /\.ps1\z/i ? 'ps' : 'sh' }
  }
  $lang = 'ps' if $lang =~ /\A(?:pwsh|powershell)(?:\.exe)?\z/i;
  $lang =~ s/[\d.]+$// if $lang =~ /^(?:python|ruby|perl|node)\d/;
  if ($lang eq 'ps') { ps_net_scan($t, $ctx, "PowerShell script $p"); return analyze_script(ps_text($t), {%$ctx, vars => {}, hash => {}, multi => {}, infile => 1, ps => 1}, $depth + 1) }
  if ($SHELL{$lang} || $lang eq 'sh') { return analyze_script($t, {%$ctx, vars => {%{$ctx->{vars}}}, multi => {}, infile => 1, ps => 0}, $depth + 1) }
  return code_scan($t, "$lang script $p", $ctx);
}
sub url_local { my $u = shift; return $u =~ m{^(?:file://|https?://(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\])(?::\d+)?(?:/|$))}i ? 1 : 0 }
sub net_cmd {
  my ($b, $w, $ctx) = @_; my @a = @$w[1 .. $#$w];
  return if grep { /^(?:--version|-V|--help|-h|--manual|-M)$/ } @a;
  return if !@a && $b !~ /^(?:telnet|ftp|nc|ncat|socat)$/;
  my @urls = grep { m{^[a-z][a-z0-9+.-]*://}i || m{^(?:[^/\s\@]+\@)?[\w-]+(?:\.[\w-]+)+\.?(?::\d+)?(?:/|$)} } @a;   # with a scheme, or a host with a dot (a user before it, a dot after it)
  push @urls, url_list_file($b, \@a, $ctx) if $b eq 'wget' || $b eq 'aria2c';
  return if @urls && !grep { !url_local($_) } @urls;
  if ($b eq 'curl') { my (undef, $q) = curl_query(\@a); @urls = map { (my $x = $_) =~ s/#.*\z//s; $x . (index($x, '?') >= 0 ? '&' : '?') . $q } @urls if length $q }   # -G sends the -d fields, and --url-query adds its own, as the query string of the read (review G13-1)
  my $wr = net_writes($b, \@a) ? {skip => 1} : undef;
  my @dn = grep { defined } map { github_local_deny($_, $wr) } @urls;
  if ($b eq 'curl' && grep { gql_url($_) } @urls) { my $g = graphql_json_deny(curl_body(\@a, $ctx->{cwd})); push @dn, $g if defined $g }   # a GraphQL query sent with curl
  my ($deny) = ((grep { !ref $_ || $_->{hard} } @dn), @dn);   # a block (a pinned commit) wins over a hint when one command reads both
  add_item($ctx, {kind => $b, key => join(' ', $b, @a), summary => head(join(' ', $b, @a)), local_deny => $deny,
    save => ((@urls && !grep { !github_url($_) } @urls) ? 1 : 0), state => ((grep { url_state($_) } @urls) ? 1 : 0), secret => may_print_secret($b, @a)});
}
sub url_list_file {   # the URLs wget or aria2c reads from a list file (-i FILE, --input-file FILE or =FILE, also at the end of a group of short options) when the guard can read it: one URL a line; a line that starts with a space (aria2c's options) is not one (review G14-4)
  my ($b, $a, $ctx) = @_; my (@f, @u);
  my $val = $b eq 'wget' ? 'oaeiBtOTwQPUlARDIX' : 'i';   # the short options that take a value
  for (my $i = 0; $i < @$a; $i++) {
    my $x = $a->[$i];
    if ($x eq '--input-file') { push @f, $a->[++$i] }
    elsif ($x =~ /\A--input-file=(.*)\z/s) { push @f, $1 }
    elsif ($x =~ /\A-([A-Za-z][^=]*)\z/s) {
      my @ch = split //, $1;
      for my $j (0 .. $#ch) { next if index($val, $ch[$j]) < 0; my $rest = join('', @ch[$j + 1 .. $#ch]); my $v = length $rest ? $rest : $a->[++$i]; push @f, $v if $ch[$j] eq 'i'; last }
    }
  }
  for my $f (@f) {
    next unless defined $f && length $f && $f ne '-';
    my $t = readable_text(abspath($f, $ctx->{cwd})) // next;
    push @u, grep { m{\A[A-Za-z][A-Za-z0-9+.-]*://\S+\z} } map { (my $l = $_) =~ s/\s+\z//; $l } grep { !/\A\s/ } split /\n/, $t;
  }
  return @u;
}
sub ps_param {   # the parameter that -NAME stands for (PowerShell takes any prefix that names only one; $exact: the whole name only), or undef
  my ($n, $exact) = @_; $n = lc $n;
  return $n if exists $PS_PARAM{$n};
  return undef if $exact;
  my @m = grep { index($_, $n) == 0 } keys %PS_PARAM;
  return @m == 1 ? $m[0] : undef;
}
sub ps_splat { my ($ctx, @a) = @_; my $h = $ctx->{hash} || {}; return map { (/\A\@([A-Za-z_]\w*)\z/ && defined $h->{lc $1}) ? ps_hash_args($h->{lc $1}) : $_ } @a }   # PowerShell's splat: @name passes the keys and values of the table in $name as -KEY VALUE (review G15-2)
sub ps_hash_args { my $t = shift // ''; my @a; while ($t =~ /([A-Za-z_][\w-]*)\s*=\s*([^\s;}]+)/g) { push @a, "-$1", $2 } return @a }
sub ps_web {   # Invoke-WebRequest or Invoke-RestMethod ($k): the URL is -Uri or the first plain word; a call that sends data (a -Method other than GET or HEAD, -CustomMethod, -Body, -InFile or -Form) is a write
  my ($k, $w, $ctx) = @_; my @a = ps_splat($ctx, @$w[1 .. $#$w]);
  my ($uri, $wr, $body, @pos);
  for (my $i = 0; $i < @a; $i++) {
    if ($a[$i] =~ /\A-([A-Za-z][\w-]*)(?::(.*))?\z/s) {
      my ($n, $v) = ($1, $2); my $p = ps_param($n);
      next unless defined $p && $PS_PARAM{$p};   # a switch, or a name it does not know
      $v = $a[++$i] // '' unless defined $v;
      if ($v =~ /\A\@\{/) { my $bal = ($v =~ tr/{//) - ($v =~ tr/}//); while ($bal > 0 && $i + 1 < @a) { my $x = $a[++$i]; $v .= " $x"; $bal += ($x =~ tr/{//) - ($x =~ tr/}//) } }   # a hashtable's words (-Headers @{...})
      if ($p eq 'uri') { $uri = $v } elsif ($p eq 'method') { $wr = 1 if $v !~ /\A(?:get|head)\z/i } elsif ($p =~ /\A(?:custommethod|infile|form)\z/) { $wr = 1 } elsif ($p eq 'body') { $body = $v }
      next;
    }
    push @pos, $a[$i];
  }
  $uri //= (grep { m{\A[A-Za-z][A-Za-z0-9+.-]*://} || github_url($_) } @pos)[0] // $pos[0];   # the first plain word, or the first that is a URL
  return if defined $uri && url_local($uri);
  my $ok = (defined $uri && length $uri) ? 1 : 0;
  my $bq = (defined $body && !$wr && $body =~ /\A\@\{(.*)\}\z/s) ? ps_hash_query($1) : undef;   # a GET whose -Body is a table: PowerShell sends its keys and values as the query string (review G13-1); any other body is sent as one, a write
  $wr = 1 if defined $body && !defined $bq;
  $uri .= (index($uri, '?') >= 0 ? '&' : '?') . $bq if $ok && defined $bq && length $bq;
  my $gql = ($ok && defined $body && gql_url($uri)) ? 1 : 0;   # a GraphQL query in -Body
  add_item($ctx, {kind => $k, key => join(' ', $k, @a), summary => head(join(' ', $w->[0], @a)), local_deny => ($gql ? graphql_json_deny($body) : $ok ? github_local_deny($uri, $wr ? {skip => 1} : undef) : undef),
    save => ($ok && github_url($uri)) ? 1 : 0, state => ($ok && url_state($uri)) ? 1 : 0, secret => may_print_secret($k, @a)});
}
sub ps_hash_query { my $t = shift // ''; my @q; while ($t =~ /([A-Za-z_][\w-]*)\s*=\s*([^\s;}]+)/g) { push @q, pct_enc($1) . '=' . pct_enc($2) } return join('&', @q) }   # the key = value pairs of a hashtable literal, as a query string
sub ps_decode {   # the text of a -EncodedCommand (base64 of UTF-16LE), or undef
  my $b64 = shift; return undef unless defined $b64 && $b64 =~ m{\A[A-Za-z0-9+/]+={0,2}\z};
  require MIME::Base64; my $raw = MIME::Base64::decode_base64($b64);
  return undef if !length($raw) || length($raw) % 2;
  return join('', map { ($_ >= 0xD800 && $_ <= 0xDFFF) ? '?' : chr($_) } unpack('v*', $raw));
}
sub cmd_host {   # cmd.exe (W7): the command its /C, /R or /K runs, read as sh once cmd's own spelling is made plain (cmd_sh), and what it reads from standard input when it has no command or stays (/K)
  my ($w, $d, $stdin, $ctx, $depth) = @_;
  my $p = cmd_parse([@$w[1 .. $#$w]], [@$d[1 .. $#$d]]);
  my $sub = {%$ctx, ps => 0, vars => {}, hash => {}, xenv => {%{$ctx->{xenv} || {}}}, multi => {}};
  if (!defined $p->[0]) { return defined $stdin ? analyze_script(cmd_sh($stdin), $sub, $depth + 1) : ($ctx->{infile} ? undef : add_possible($ctx, 'shell-stdin', "$w->[0] reads its commands from stdin")) }
  add_possible($ctx, 'dynamic-script', 'cmd with a command built at run time: ' . head(join(' ', @$w))) if (grep { $_ } @$d[1 .. $#$d]) && !$ctx->{infile};
  analyze_script(cmd_sh($stdin), $sub, $depth + 1) if $p->[2] && defined $stdin;
  return analyze_script(cmd_sh($p->[0]), $sub, $depth + 1);
}
sub ps_host {   # pwsh or powershell: the PowerShell its -Command, -EncodedCommand or -File runs (Windows PowerShell also takes the command as its first plain word, pwsh a script file)
  my ($w, $d, $stdin, $ctx, $depth, $uns) = @_;
  my $win = $w->[0] =~ /powershell(?:\.exe)?\z/i ? 1 : 0;
  my $run = sub {
    my ($t, $dy) = @_;
    add_possible($ctx, 'dynamic-script', 'PowerShell with a script built at run time: ' . head(join(' ', @$w))) if $dy && !$ctx->{infile};
    ps_net_scan($t, $ctx);
    return analyze_script(ps_text($t), {%$ctx, ps => 1, vars => {}, hash => {}, xenv => {%{$ctx->{xenv} || {}}}, multi => {}}, $depth + 1);
  };
  for (my $i = 1; $i < @$w; $i++) {
    my $x = $w->[$i];
    if ($x !~ ($win ? qr{\A[-/]} : qr{\A-})) {   # the first plain word
      return $win ? $run->(join(' ', @$w[$i .. $#$w]), (grep { $_ } @$d[$i .. $#$d]) ? 1 : 0) : analyze_file($x, $ctx, $depth, 0, 'ps', [@$w[$i + 1 .. $#$w]], $uns);
    }
    (my $o = lc $x) =~ s{\A(?:--?|/)}{}; my $att = $o =~ s/:.*\z//s;
    if ($o =~ /\A(?:c|co|com|comm|comma|comman|command)\z/) {
      my @r = @$w[$i + 1 .. $#$w]; return unless @r;
      if (@r == 1 && $r[0] eq '-') { return defined $stdin ? $run->($stdin, 0) : ($ctx->{infile} ? undef : add_possible($ctx, 'shell-stdin', "$w->[0] reads its script from stdin")) }
      return $run->(join(' ', @r), (grep { $_ } @$d[$i + 1 .. $#$d]) ? 1 : 0);
    }
    if ($o =~ /\A(?:cwa|commandwithargs)\z/) { return $run->($w->[$i + 1] // '', $d->[$i + 1]) }
    if ($o =~ /\A(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\z/) {
      my $t = $d->[$i + 1] ? undef : ps_decode($w->[$i + 1]);
      return defined $t ? $run->($t, 0) : ($ctx->{infile} ? undef : add_possible($ctx, 'dynamic-script', 'PowerShell with an encoded script the guard can not read: ' . head(join(' ', @$w))));
    }
    if ($o =~ /\A(?:f|fi|fil|file)\z/) { return analyze_file($w->[$i + 1], $ctx, $depth, 0, 'ps', [@$w[$i + 2 .. $#$w]], $uns) }
    return if $o =~ /\A(?:\?|h|help)\z/ || (!$win && $o =~ /\A(?:v|ve|ver|vers|versi|versio|version)\z/);
    $i++ if !$att && $o =~ /\A(?:v|ve\w*|ex|ep|exe\w*|inp|if|inputf\w*|o|of|ou\w*|w|wi\w*|wd|wo\w*|config\w*|cu\w*|settings\w*|ps\w*|ea|encodeda\w*)\z/;   # a parameter that takes a value
  }
  return;
}
sub ps_stmt {   # PowerShell: $name = value sets the variable when the value is one word; more words run as a command and leave the variable unknown. Any other statement that starts with a variable is an expression that runs nothing. Returns 0 when nothing is left to run
  my ($raw, $w, $d, $ctx) = @_;
  return 1 unless @$raw && $raw->[0] =~ /\A\x02([^\x03]*)\x03(.*)\z/s;
  my ($n, $rest) = (lc $1, $2); my ($op, @vw, @vd);
  if ($rest eq '' && @$raw > 1 && $raw->[1] =~ /\A(?:[-+*\/%]|\?\?)?=\z/) { $op = $raw->[1]; @vw = @$w[2 .. $#$w]; @vd = @$d[2 .. $#$d] }
  elsif ($rest =~ /\A((?:[-+*\/%]|\?\?)?=)(.*)\z/s) { $op = $1; my $v1 = $2; my ($v, $dy) = resolve($v1, $ctx); @vw = ((length $v1 ? $v : ()), @$w[1 .. $#$w]); @vd = ((length $v1 ? $dy : ()), @$d[1 .. $#$d]) }
  else { return 0 }
  delete $ctx->{vars}{$n}; delete $ctx->{hash}{$n} if $ctx->{hash};
  if ($op eq '=' && @vw && $vw[0] =~ /\A\@\{/) {   # a hashtable, kept for a splat of it (@name) later (review G15-2)
    my $t = join(' ', @vw);
    if (($t =~ tr/{//) == ($t =~ tr/}//) && $t =~ /\}\z/) { ($ctx->{hash} //= {})->{$n} = $t; return 0 }
  }
  if (@vw == 1) { $ctx->{vars}{$n} = $vw[0] if $op eq '=' && !$vd[0]; return 0 }
  return 0 unless @vw;
  @$w = @vw; @$d = @vd; return 1;
}
sub ps_text {   # PowerShell text in the form the sh reader takes: its quotes, backtick escapes and literal backslashes rewritten, a script block's braces as statement breaks (a hashtable's, and braces inside a word, stay), comments dropped, $env:NAME and $scope:name as the plain name
  my $s = shift // ''; return $s if length($s) > 262_144;   # too large to read: analyze_script says so
  my $len = length $s; pos($s) = 0;
  my $sq = sub { my $t = shift; $t =~ s/'/'"'"'/g; return "'$t'" };
  my ($code, $str);
  my $var = sub {   # at a $
    return '${' . $1 . '}' if $s =~ /\G\$\{(?:[A-Za-z]\w*:(?!:))?([^}\n]{0,512})\}/gc;
    return '${' . $1 . '}' if $s =~ /\G\$[A-Za-z]\w*:(?!:)([A-Za-z_]\w*)/gc;
    $s =~ /\G\$/gc; return '$';
  };
  $str = sub {   # a double-quoted string, from after its opening quote; $end: the end of a here-string
    my $end = shift; my $o = '"';
    while (pos($s) < $len) {
      if (defined $end ? $s =~ /\G$end/gc : $s =~ /\G"(?!")/gc) { return $o . '"' }
      if (!defined $end && $s =~ /\G""/gc) { $o .= '\\"'; next }
      if ($s =~ /\G\x60(.)/gcs) { my $c = $1; $o .= $c eq 'n' ? "\n" : $c eq 't' ? "\t" : $c =~ /[0abefrv]/ ? '' : $c =~ /["\\\$\x60]/ ? "\\$c" : $c; next }
      if ($s =~ /\G\$\(/gc) { $o .= '$(' . $code->(1) . ')'; next }
      if (substr($s, pos($s), 1) eq '$') { $o .= $var->(); next }
      if ($s =~ /\G\\/gc) { $o .= '\\\\'; next }
      if ($s =~ /\G"/gc) { $o .= '\\"'; next }   # a quote inside a here-string
      $s =~ /\G([^"\x60\$\\]+|.)/gcs; $o .= $1;
    }
    return $o . '"';
  };
  $code = sub {   # code, up to the ) that closes a $( when $close is set
    my $close = shift; my ($o, $par, $start, @br) = ('', 0, 1);   # @br: the open braces (0 a script block, 1 a hashtable, 2 a brace inside a word)
    while (pos($s) < $len) {
      if ($s =~ /\G<#.*?(?:#>|\z)/gcs) { $o .= ' '; $start = 1; next }
      if ($start && $s =~ /\G#[^\n]*/gc) { next }
      if ($s =~ /\G\x60\r?\n/gc) { $o .= ' '; $start = 1; next }   # a line continuation
      if ($s =~ /\G\x60(.)/gcs) { $o .= "\\$1"; $start = 0; next }
      if ($s =~ /\G\@'[ \t]*\r?\n(.*?)(?:\r?\n'\@|\z)/gcs) { $o .= $sq->($1); $start = 0; next }
      if ($s =~ /\G\@"[ \t]*\r?\n/gc) { $o .= $str->(qr/\r?\n"\@/); $start = 0; next }
      if ($s =~ /\G'((?:[^']|'')*)'?/gc) { (my $t = $1) =~ s/''/'/g; $o .= $sq->($t); $start = 0; next }
      if ($s =~ /\G"/gc) { $o .= $str->(undef); $start = 0; next }
      if ($s =~ /\G\$\(/gc) { $o .= '$(' . $code->(1) . ')'; $start = 0; next }
      if (substr($s, pos($s), 1) eq '$') { $o .= $var->(); $start = 0; next }
      if ($s =~ /\G\@\{/gc) { push @br, 1; $o .= '@{'; $start = 1; next }
      if ($s =~ /\G\{/gc) { push @br, ($start ? 0 : 2); $o .= $start ? ' ; ' : '{'; next }
      if ($s =~ /\G\}/gc) { my $h = pop(@br) // 2; $o .= $h ? '}' : ' ; '; $start = $h ? 0 : 1; next }
      if ($s =~ /\G([;\n])/gc) { $o .= (@br && $br[-1] == 1) ? ' ' : $1; $start = 1; next }   # in a hashtable, ; and a new line part its entries
      if ($s =~ /\G\(/gc) { $par++; $o .= '('; $start = 1; next }
      if ($s =~ /\G\)/gc) { return $o if $close && !$par; $par-- if $par; $o .= ')'; $start = 1; next }
      if ($s =~ /\G\\/gc) { $o .= '\\\\'; $start = 0; next }
      if ($s =~ /\G([ \t\r|&]+)/gc) { $o .= $1; $start = 1; next }
      $s =~ /\G([^\s'"\x60\$\@{}();\\|&#<]+|.)/gcs; $o .= $1; $start = 0;
    }
    return $o;
  };
  my $r = $code->(0); undef $code; undef $str; return $r;
}
my %CLONE_VAL = map { $_ => 1 } qw(-j --jobs --template --reference --reference-if-able -o --origin -b --branch --revision -u --upload-pack --depth --shallow-since --shallow-exclude --separate-git-dir --ref-format -c --config --server-option --filter --bundle-uri);   # git clone options that take their value as the next word
sub clone_bundle_opt { my $x = shift; return ($x =~ /^--[\w-]+\z/ && length($x) >= 4 && index('--bundle-uri', $x) == 0) ? 1 : 0 }   # --bundle-uri, or a prefix of it down to --bu (git takes a long option by any prefix that names only it)
sub clone_words {   # git clone [options] [--] REPO [DIR]: the words that are not options or an option's separate value (--depth 1, -b main, --reference PATH), so the first is the repo
  my @r = @_; my @p;
  while (@r) { my $x = shift @r; if ($x eq '--') { push @p, @r; last } if ($x =~ /^-/) { shift @r if $CLONE_VAL{$x} || clone_bundle_opt($x); next } push @p, $x }
  return @p;
}
sub clone_bundles {   # the URIs a git clone is given with --bundle-uri (URI as the next word or after =, the option also by a prefix down to --bu): git fetches each before it clones
  my @r = @_; my @u;
  while (@r) {
    my $x = shift @r; last if $x eq '--';
    if ($x =~ /^(--[\w-]+)=(.*)\z/s && clone_bundle_opt($1)) { push @u, $2; next }
    if (clone_bundle_opt($x)) { push @u, shift(@r) // ''; next }
    shift @r if $x =~ /^-/ && $CLONE_VAL{$x};
  }
  return @u;
}
sub git_cmd {
  my ($w, $d, $ctx, $depth) = @_; my @w = @$w; shift @w; my $gdir = $ctx->{cwd}; my %inl;
  my $gd = exists $ctx->{xenv}{GIT_DIR} ? ($ctx->{xenv}{GIT_DIR} // '') : undef;   # the repository that GIT_DIR or --git-dir names, wherever git runs ('' when it is built at run time)
  while (@w && $w[0] =~ /^-/) {
    my $o = shift @w;
    if ($o eq '-C') { $gdir = abspath(shift(@w) // '.', $gdir) }
    elsif ($o eq '-c') { my $kv = shift(@w) // ''; $inl{lc $1} = $2 if $kv =~ /^alias\.([^=]+)=(.*)$/si }
    elsif ($o =~ /^--git-dir(?:=(.*))?$/s) { $gd = defined $1 ? $1 : shift(@w) // '' }
    elsif ($o =~ /^--(?:work-tree|namespace|exec-path|super-prefix|config-env)$/) { shift @w }
    elsif ($o =~ /^--(?:version|help)$|^-[vh]$/) { return }
  }
  return unless @w;
  my $sub = shift @w;
  if (!$GIT_BUILTIN{$sub}) {
    my $al = exists $inl{lc $sub} ? $inl{lc $sub} : git_alias($sub, $gdir);
    if (defined $al) {
      return analyze_script(substr($al, 1) . ' ' . join(' ', @w), {%$ctx, cwd => $gdir}, $depth + 1) if $al =~ /^!/;
      return git_cmd(['git', '-C', $gdir, split(' ', $al), @w], [], $ctx, $depth + 1) if $depth < 5;
    }
    return;
  }
  my @args = $sub eq 'clone' ? clone_words(@w) : grep { !/^-/ } @w; my $s2 = $args[0] // '';
  my $net;
  if ($sub =~ /^(?:fetch|clone|pull|push|ls-remote|fetch-pack|send-pack|http-fetch|http-push|request-pull)$/) { $net = $sub }
  elsif ($sub eq 'remote') { $net = "remote $s2" if $s2 =~ /^(?:update|prune)$/ || ($s2 eq 'show' && !grep { $_ eq '-n' } @w) || ($s2 eq 'add' && grep { /^(?:-f|--fetch)$/ } @w) || ($s2 eq 'set-head' && grep { /^(?:-a|--auto)$/ } @w) }
  elsif ($sub eq 'submodule') {
    if ($s2 eq 'foreach') { my @r = @w; shift @r while @r && $r[0] ne 'foreach'; shift @r; shift @r while @r && $r[0] =~ /^-/; return analyze_script(join(' ', @r), {%$ctx, cwd => $gdir}, $depth + 1) }
    $net = "submodule $s2" if $s2 =~ /^(?:update|add)$/ && !grep { $_ eq '--no-fetch' } @w;
  }
  elsif ($sub eq 'lfs') { $net = "lfs $s2" if $s2 =~ /^(?:fetch|pull|push|clone)$/ }
  elsif ($sub eq 'archive') { $net = 'archive --remote' if grep { /^--remote/ } @w }
  elsif ($sub eq 'svn') { $net = "svn $s2" if $s2 =~ /^(?:fetch|clone|rebase|dcommit|init)$/ }
  elsif ($sub eq 'maintenance') { $net = 'maintenance prefetch' if grep { /prefetch/ } @w }
  return unless $net;
  my $bnet = ($sub eq 'clone' && grep { !m{^file://}i && !url_local($_) && /:/ } clone_bundles(@w)) ? 1 : 0;   # a bundle URI that is not a local file or this machine (url_local) is fetched over the network first: then even a clone from a local path is an external call
  my @urls = grep { m{^(?:[a-z+]+://|git\@|[\w.-]+\@[\w.-]+:)}i } @args;
  return if !$bnet && @urls && !grep { !m{^file://}i } @urls;
  return if !$bnet && $sub eq 'clone' && @args && ($args[0] =~ m{^(?:/|\.\.?/|file://)}i || ($args[0] !~ m{://|^[\w.-]+\@|^[\w.-]+:} && -e abspath($args[0], $gdir)));
  my $deny = ($sub eq 'clone' && @args) ? clone_deny($args[0]) : undef;
  my $top = !defined $gd ? (git_top($gdir) // $gdir) : !length $gd ? '' : do { (my $g = abspath($gd, $gdir)) =~ s{/+$}{}; $g =~ s{/\.git$}{}; $g };   # a .git folder named by --git-dir or GIT_DIR stands for the clone it is in (a relative one is read from where git ends up running); a bare one has no clone to read
  $deny //= fetch_sha_deny($top, \@w, \@args) if $sub eq 'fetch' && length $top;
  if (!@urls && $sub =~ /^(?:fetch|pull|push|ls-remote|remote)$/ && -d "$top/.git") {
    my $rm = git_remote_urls($top);
    my @names = ((grep { $_ eq '--all' } @w) || $sub eq 'remote') ? keys %$rm : ((defined $args[0] && exists $rm->{$args[0]}) ? $args[0] : 'origin');
    my @ru = map { @{$rm->{$_} || []} } @names;
    return if @ru && !grep { !m{^(?:/|\./|\.\./|file://)}i } @ru;
  }
  add_item($ctx, {kind => 'git', key => "git $sub " . join(' ', @w) . " @ $top", summary => head("git $sub " . join(' ', @w)) . ($sub eq 'clone' ? '' : " (in $top)"),
    local_deny => $deny, nodedupe => ($sub eq 'push' ? 1 : 0), save => 1, mutation => ($sub eq 'push' ? 1 : 0),
    state => (($sub =~ /^(?:fetch|pull|ls-remote|fetch-pack)$/ || $net =~ /^remote /) ? 1 : 0), secret => may_print_secret(do { my (@x, @s) = @$w; while (@x) { my $o = shift @x; if ($o eq '-C') { shift @x; next } push @s, $o } @s })});   # the words without the folder of -C (a clone path is not what the call prints)
}
sub git_remote_urls {
  my $top = shift; my (%u, $cur);
  for my $l (split /\n/, slurp("$top/.git/config", 262_144) // '') {
    if ($l =~ /^\s*\[\s*remote\s+"([^"]+)"\s*\]/) { $cur = $1; next }
    if ($l =~ /^\s*\[/) { $cur = undef; next }
    push @{$u{$cur}}, $1 if defined $cur && $l =~ /^\s*(?:push)?url\s*=\s*(\S+)/i;
  }
  return \%u;
}
sub git_top { my $d = shift // ''; for (1 .. 40) { return $d if -e "$d/.git"; last unless $d =~ s{/[^/]+$}{}; last if $d eq '' } return undef }
my %ALIAS_CACHE;
sub git_alias {
  my ($name, $gdir) = @_;
  my $top = git_top($gdir);
  my @files = (($ENV{HOME} // '') . '/.gitconfig', ($ENV{HOME} // '') . '/.config/git/config', ($top ? ("$top/.git/config") : ()));
  my $found;
  for my $f (@files) {
    my $t = $ALIAS_CACHE{$f} //= (slurp($f, 262_144) // ''); my $in = 0;
    for my $l (split /\n/, $t) {
      if ($l =~ /^\s*\[\s*([^\]\s]+)/) { $in = lc($1) eq 'alias' ? 1 : 0; next }
      if ($in && $l =~ /^\s*([\w-]+)\s*=\s*(.*?)\s*$/ && lc($1) eq lc($name)) { ($found = $2) =~ s/^"(.*)"$/$1/ }
    }
  }
  return $found;
}
sub gh_repo_from_url {   # the org and repo of a GitHub URL: https, http, ssh, git and git+ssh forms (with a user, a user:password or a port), scp style, github.com/org/repo, or org/repo; "." and ".." name no repo
  my $u = shift // ''; my ($o, $r);
  if ($u =~ m{^(?:(?:https?|ssh|git\+ssh|git)://)?(?:[\w.-]+(?::[^@/\s]*)?\@)?(?:www\.)?github\.com(?::\d+)?[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/.*)?$}i) { ($o, $r) = ($1, $2) }
  elsif ($u =~ m{^([\w.-]+)/([\w.-]+)$}) { ($o, $r) = ($1, $2) }
  return () unless defined $r && $o =~ /[^.]/ && $r =~ /[^.]/;
  return ($o, $r);
}
our %BIRTH;
sub clone_path {
  my ($org, $repo) = @_; my $p = "$O{clones}/$org/$repo";
  if (!-d $p) {   # GitHub reads an owner and a repo name in any letter case, and so does a disk that ignores case; on one that does not (Linux), the clone whose folder names match in another case, when exactly one does (review G13-3)
    my $o = ci_child($O{clones}, $org); my $r = defined $o ? ci_child("$O{clones}/$o", $repo) : undef;
    return undef unless defined $r; $p = "$O{clones}/$o/$r";
  }
  return undef if $REPLAY && defined $BIRTH{$p} && $BIRTH{$p} > now();
  return $p;
}
sub url_dots {   # a URL with the . and .. parts of its path resolved, as curl, wget and browsers send it (review G14-2); text with no scheme comes back as it was
  my $u = shift // '';
  my ($pre, $path, $post) = $u =~ m{\A([A-Za-z][A-Za-z0-9+.-]*://[^/?#]*)(/[^?#]*)(.*)\z}s or return $u;
  return $u unless $path =~ m{/\.\.?(?:/|\z)};
  my @seg = split m{/}, $path, -1; shift @seg; my @out;
  for my $i (0 .. $#seg) {
    my $s = $seg[$i];
    if ($s eq '..') { pop @out; push @out, '' if $i == $#seg }
    elsif ($s eq '.') { push @out, '' if $i == $#seg }
    else { push @out, $s }
  }
  return $pre . '/' . join('/', @out) . $post;
}
sub ci_child { my ($dir, $name) = @_; return undef if !defined $name || $name =~ /\A\.\.?\z/ || !opendir(my $dh, $dir); my @m = grep { $_ ne '.' && $_ ne '..' && lc $_ eq lc $name && -d "$dir/$_" } readdir $dh; closedir $dh; return @m == 1 ? $m[0] : undef }   # the one folder in $dir whose name is $name in any letter case
sub head_sha {
  my $p = shift; my $h = slurp("$p/.git/HEAD", 200) // ''; chomp $h;
  if ($h =~ /^ref:\s*(\S+)/) {
    my $ref = $1; my ($br) = $ref =~ m{refs/heads/(.+)$};
    my $s = slurp("$p/.git/$ref", 100);
    if (defined $s) { chomp $s; return substr($s, 0, 12) . ($br ? " on $br" : '') }
    my $pr = slurp("$p/.git/packed-refs", 4_000_000) // '';
    return substr($1, 0, 12) . ($br ? " on $br" : '') if $pr =~ /^([0-9a-f]{40}) \Q$ref\E$/m;
    return '?';
  }
  return substr($h, 0, 12);
}
sub fetch_age { my $p = shift; my $m = (stat "$p/.git/FETCH_HEAD")[9]; return defined $m ? 'last fetched ' . iso($m) : 'no FETCH_HEAD' }
our %PRES;
sub clone_deny {
  my $u = shift; my ($org, $repo) = gh_repo_from_url($u) or return undef;
  return undef if $REPLAY && $IN && ($PRES{$IN->{tool_use_id} // ''} // '') eq 'artifact';
  my $p = clone_path($org, $repo) or return undef;
  my $wt = '';   # a working tree on a local branch that is not where the remote's branch was at the last fetch: reading its files is not reading the remote's state
  if ((slurp("$p/.git/HEAD", 200) // '') =~ m{\Aref:\s*refs/heads/([\w./-]+?)\s*\z} && index($1, '..') < 0) {
    my $br = $1; my ($hs, $os) = (ref_sha($p, "refs/heads/$br"), ref_sha($p, "refs/remotes/origin/$br"));
    $wt = " Its working tree is on the local branch $br, which is not where origin/$br was at the last fetch (" . substr($os, 0, 12) . "): read the remote's state with git -C $p show origin/$br:PATH or git -C $p log origin/$br." if defined $hs && defined $os && $hs ne $os;
  }
  return {soft => 1, marker => 'clonehint', key => lc("$org/$repo"), tag => 'clone', given => ' (already cloned; clone hint already given)',   # a hint: the first clone of a repo that is already cloned is denied per repo per session, later ones go through
    msg => "$org/$repo is already cloned at $p (HEAD " . head_sha($p) . ', ' . fetch_age($p) . "). Use that clone.$wt If it needs newer commits, refresh it once with git -C $p fetch origin BRANCH (or git -C $p fetch origin for every branch). This is a hint, shown once per repo per session, so running the same clone again sends it."};
}
sub git_child_env {   # the environment of the guard's own git children, which only look into a clone: no optional locks, and no fetch. In a partial clone a missing object is not fetched from the clone's remote (GIT_NO_LAZY_FETCH, git 2.44 and later) and reads as not in the clone; an older git, which ignores that, is refused every transport (GIT_ALLOW_PROTOCOL), so its look fails and the call is allowed, as for any failed look; and git never prompts
  @ENV{qw(GIT_OPTIONAL_LOCKS GIT_NO_LAZY_FETCH GIT_ALLOW_PROTOCOL GIT_TERMINAL_PROMPT)} = ('0', '1', 'none', '0');
}
sub git_has {
  my ($p, $spec) = @_;
  my $pid = open(my $fh, '-|'); return 0 unless defined $pid;
  if (!$pid) { open STDERR, '>', '/dev/null'; git_child_env(); my $git = -x '/usr/bin/git' ? '/usr/bin/git' : 'git'; exec $git, '-C', $p, 'cat-file', '-e', $spec; exit 127 }
  my @x = <$fh>; close $fh; return $? == 0 ? 1 : 0;
}
sub local_spec {   # what a file read at $ref is answered from: (what the command shows, what git reads), or () when the clone lacks it. A branch is read as origin/NAME, where the remote had it at the last fetch (a local branch of that name can be behind it or hold unpushed commits), a tag as refs/tags/NAME, a commit SHA as given, and HEAD as origin/HEAD, or as the clone's HEAD when it has no origin/HEAD
  my ($p, $ref, $path) = @_; return () if $ref =~ /^-/ || $path =~ /^-/;
  my @c = $ref eq 'HEAD' ? (['origin/HEAD', 'refs/remotes/origin/HEAD'], ['HEAD', 'HEAD'])
        : sha40($ref) ? ([$ref, $ref])
        : $ref =~ m{^(?:refs/)?heads/(.+)$} ? (["origin/$1", "refs/remotes/origin/$1"])
        : $ref =~ m{^(?:refs/)?tags/(.+)$} ? (["refs/tags/$1", "refs/tags/$1"])
        : (["origin/$ref", "refs/remotes/origin/$ref"], ["refs/tags/$ref", "refs/tags/$ref"], ($ref =~ /^[0-9a-f]{7,39}$/i ? ([$ref, $ref]) : ()));
  for my $c (@c) { return ("$c->[0]:$path", $c->[1]) if git_has($p, "$c->[1]:$path") }
  return ();
}
sub ref_sha {   # the commit a branch ref names, from the clone's files (the loose ref, then packed-refs); undef when they don't say
  my ($p, $ref) = @_; my $s = slurp("$p/.git/$ref", 200);
  if (defined $s) { return $s =~ /\A([0-9a-f]{40}|[0-9a-f]{64})\s*\z/ ? $1 : undef }
  my $pr = slurp("$p/.git/packed-refs", 4_000_000) // ''; return $pr =~ /^([0-9a-f]{40}|[0-9a-f]{64}) \Q$ref\E$/m ? $1 : undef;
}
sub wt_clause {   # what follows the local command for a file read: whether the file in the working tree is the same (HEAD at the commit read) or not; '.' when git can't tell
  my ($p, $rev, $path) = @_; return '.' unless defined $rev && length $path;
  return '.' if defined $R1_END && Time::HiRes::time() > $R1_END;   # past this call's clone-check budget: no more git
  my @a = eval { clone_probe($p, "$rev^{commit}", 'HEAD^{commit}') };
  return '.' unless @a == 2 && ref $a[0] eq 'HASH' && ref $a[1] eq 'HASH';
  return " (or open $p/$path: the working tree is checked out at that commit)." if $a[0]{sha} eq $a[1]{sha};
  my $br = ((slurp("$p/.git/HEAD", 200) // '') =~ m{\Aref:\s*refs/heads/(\S+)}) ? " on $1" : '';
  return " (not $p/$path: the working tree is checked out at " . substr($a[1]{sha}, 0, 12) . "$br, another commit).";
}
sub name_hint {   # the clone has the answer at a branch, tag, HEAD or the default branch, but the clone may be behind GitHub: the first such read per repo per session is denied with the local command, later ones go through. A pinned SHA is not this: it stays a block
  my ($org, $repo, $tag, $msg) = @_;
  return {soft => 1, marker => 'namehint', key => lc("$org/$repo"), tag => $tag, given => ' (the local clone has it; name hint already given)',
    msg => "$msg This is a hint, shown once per repo per session, so running the same call again sends it."};
}
sub abbr_sha {   # for a 7 to 39 character hex ref that git has already resolved in the clone (local_spec): is it a short SHA (pinned) or the name of a branch, remote branch or tag? No git process: the loose refs, then packed-refs. A clone whose refs this can't read (no .git/refs folder, or refs kept in reftable) says no, so the call gets the hint
  my ($p, $ref) = @_; return 0 unless $ref =~ /^[0-9a-f]{7,39}$/i && -d "$p/.git/refs" && !-e "$p/.git/reftable";   # a clone that keeps its refs in reftable has none of these files
  for my $r ("refs/tags/$ref", "refs/heads/$ref", "refs/remotes/origin/$ref") { return 0 if -e "$p/.git/$r" }
  my $pk = "$p/.git/packed-refs"; return 1 unless -e $pk;
  return 0 if (-s $pk) > 8_000_000;   # more than is read: doubt
  my $t = slurp($pk, 8_000_000); return 0 unless defined $t;
  return ($t =~ m{^[0-9a-f]{40,64} refs/(?:tags|heads|remotes/origin)/\Q$ref\E$}mi) ? 0 : 1;
}
sub github_local_deny {
  my ($u, $opt) = @_; $u = url_dots(url_norm($u // ''));   # $opt->{skip}: the call is a write, or asks for data a clone doesn't hold, so the commit, history, blob, tree, compare and branch rules don't apply
  my ($org, $repo, $ref, $path);
  if ($u =~ m{^https?://raw\.githubusercontent\.com/([\w.-]+)/([\w.-]+)/([^/]+)/(.+?)(?:\?.*)?$}i) { ($org, $repo, $ref, $path) = ($1, $2, $3, $4) }
  elsif ($u =~ m{^https?://raw\.githubusercontent\.com/([\w.-]+)/([\w.-]+)/([0-9a-f]{7,40})/?(?:[?#].*)?$}i) {   # a commit and no path left (a part built at run time that expanded to nothing): only the class rule for a held commit can answer it
    my ($o2, $r2, $c2) = ($1, $2, $3); my $p2 = clone_path($o2, $r2) or return undef;
    return held_commit_deny($o2, $r2, $p2, $c2, undef);
  }
  elsif ($u =~ m{^https?://(?:www\.)?github\.com/([\w.-]+)/([\w.-]+)/(?:blob|raw|tree)/([^/]+)/?(.*?)(?:[?#].*)?$}i) { ($org, $repo, $ref, $path) = ($1, $2, $3, $4) }
  elsif (my @m = $u =~ m{^(?:https?://api\.github\.com/|/?)repos/([\w.-]+)/([\w.-]+)/(?:contents|readme)(?:/([^?#]*))?(?:\?([^#]*))?}i) {   # the ref anywhere in the query, percent-decoded (a GET's fields come after the endpoint's own query)
    my $q = query_of($m[3]); ($org, $repo, $path, $ref) = ($m[0], $m[1], $m[2] // '', (defined $q->{ref} && length $q->{ref}) ? $q->{ref} : 'HEAD');
  }
  else { return family_local_deny($u, $opt) }
  my $p = clone_path($org, $repo) or return undef;
  $path //= ''; $path =~ s{/+$}{}; $path = pct_dec($path);   # the path as GitHub reads it: its %XX escapes decoded (review G14-2)
  my $ov = ($REPLAY && $IN) ? $PRES{$IN->{tool_use_id} // ''} : undef;
  return undef if defined $ov && $ov eq 'artifact';
  return undef unless defined $ov || r1_time_ok();
  my $state = '(HEAD ' . head_sha($p) . ', ' . fetch_age($p) . ')';
  my $fetch = "git -C $p fetch origin" . (($ref eq 'HEAD' || sha40($ref) || $ref !~ m{^[\w./-]+$}) ? '' : " $ref");   # the sanctioned refresh (T3)
  my ($spec, $rev) = defined $ov ? ($ov eq 'present' ? ("$ref:$path", undef) : ()) : local_spec($p, $ref, $path);   # a replay has no clone to ask about the working tree
  if (defined $spec) {
    my $pinned = (sha40($ref) || ($spec eq "$ref:$path" && abbr_sha($p, $ref))) ? 1 : 0;   # a pinned commit never changes: a block. A branch, tag or HEAD gets the hint, once per repo per session
    my $msg = "this reads $org/$repo content from GitHub, and the local clone at $p already has it (" . fetch_age($p) . "). Read it locally instead: git -C $p show " . shq($spec)
      . wt_clause($p, $rev, $path)
      . ($pinned ? ' A commit SHA never changes, so the clone is current for it.'
                 : " If the clone may be behind the remote for this task, refresh it once with $fetch (one external call), then read it locally.");
    return $pinned ? $msg : name_hint($org, $repo, 'file/name', $msg);
  }
  if (!defined $ov) { my $hd = held_commit_deny($org, $repo, $p, $ref, $path); return $hd if defined $hd }   # a pinned commit the clone holds answers any path at it
  return {soft => 1, key => "$org/$repo", msg => "this reads $org/$repo content from GitHub; the repo is cloned at $p $state, but $ref:" . (length $path ? $path : '.') . " is not in the clone yet. "
    . "If you will read more than this one file, run $fetch once (one external call) and then use git -C $p show <ref>:<path> locally. If you need only this file, run the same call again: this hint is shown once per repo per session."};
}
sub held_commit_deny {   # the class rule for a read at a pinned commit (review G14-1): when the clone holds the commit, every path at it is answered locally, whatever spells the path (a part built at run time, a URL glob, a list the guard can't read) and even a path that is not there (git says so, as GitHub would): a block. A partial clone may lack a file's content, so it keeps the missing-object hint; a git failure or a spent budget allows the call (rule 1 is about waste)
  my ($org, $repo, $p, $ref, $path) = @_;
  return undef if $REPLAY || !(sha40($ref) || abbr_sha($p, $ref)) || clone_partial($p) || !r1_time_ok();
  my @a = eval { clone_probe($p, "$ref^{commit}") };
  if ($@) { (my $e = $@) =~ s/\s+$//; note_error("rule 1: clone check failed for $org/$repo at $ref, the call is allowed: " . clip($e, 200)); return undef }
  return undef unless @a == 1 && ref $a[0] eq 'HASH' && index($a[0]{sha}, lc $ref) == 0;
  return "this reads $org/$repo content at commit $ref from GitHub, and the local clone at $p has that commit (" . fetch_age($p) . '), so every file at it is local'
    . ((defined $path && length $path) ? ' (' . clip($path, 120) . ' as written is not a path at that commit)' : '')
    . ". Read it locally instead: git -C $p show $ref:PATH, and git -C $p ls-tree -r --name-only $ref lists the paths. A commit SHA never changes, so the clone is current for it.";
}
sub clone_partial { my $c = slurp((shift) . '/.git/config', 1_000_000) // ''; return $c =~ /^\s*(?:promisor\s*=\s*true|partialclonefilter\s*=|partialclone\s*=)/mi ? 1 : 0 }   # a partial clone (made with --filter): it can hold a commit without the content of its files
# ---------- rule 1 for more GitHub reads: a commit, commit history, a blob, a tree, a comparison, a branch head; and a fetch of a commit the clone has ----------
# One git process (cat-file --batch-check) answers every spelling of every ref in a call. A git failure, a timeout or a ref that can't be parsed never
# denies: the call is allowed and the reason goes to errors.log (rule 1 is about waste, not safety).
sub r1_time_ok {   # 0 once this call's clone checks have used rule1_secs (default 8 s): the rest of the call goes through unexamined (this rule is about waste, not safety)
  return 1 unless defined $R1_END && Time::HiRes::time() > $R1_END;
  note_error('rule 1: the clone checks of this call passed their ' . ($O{rule1_secs} // 8) . ' s budget, so the rest of the call is allowed unexamined (this rule is about waste, not safety)') unless $R1_OVER++;
  return 0;
}
our $PROBE_HOOK;   # replay only: sub ($clone, $epoch, @specs) that answers as the clone was at that time (loaded by --probe-lib); an empty answer means "use git"
sub clone_probe {   # one answer per spec: {sha, type}, undef (not in the clone) or 'ambiguous'; dies when git fails or is too slow
  my ($p, @specs) = @_;
  if ($REPLAY && $PROBE_HOOK) { my @r = $PROBE_HOOK->($p, now(), @specs); return @r if @r }
  my $git = $O{git} // (-x '/usr/bin/git' ? '/usr/bin/git' : 'git'); my $secs = $O{probe_secs} // 5;
  pipe(my $cin, my $cout) or die "pipe: $!\n"; pipe(my $rin, my $rout) or die "pipe: $!\n";
  my $pid = fork; die "fork: $!\n" unless defined $pid;
  if (!$pid) {
    close $cout; close $rin; open STDIN, '<&', $cin or exit 127; open STDOUT, '>&', $rout or exit 127; open STDERR, '>', '/dev/null';
    git_child_env(); { no warnings; exec {$git} $git, '-C', $p, 'cat-file', '--batch-check' } exit 127;
  }
  close $cin; close $rout;
  my $wp = fork; die "fork: $!\n" unless defined $wp;   # a child feeds the specs, so a long list can't block on a full pipe while git waits for us to read
  if (!$wp) { close $rin; local $SIG{PIPE} = 'IGNORE'; print {$cout} map { "$_\n" } @specs; close $cout; require POSIX; POSIX::_exit(0) }
  close $cout;
  my ($buf, $fds, $end) = ('', '', Time::HiRes::time() + $secs); vec($fds, fileno($rin), 1) = 1;
  while (1) {
    my $left = $end - Time::HiRes::time();
    if ($left <= 0) { kill 'KILL', $pid, $wp; waitpid $pid, 0; waitpid $wp, 0; die "git did not answer within $secs s\n" }
    my $n = select(my $ready = $fds, undef, undef, $left); next if $n <= 0;
    my $got = sysread($rin, my $chunk, 65536); die "read: $!\n" unless defined $got; last unless $got; $buf .= $chunk;
  }
  close $rin; waitpid $pid, 0; my $gst = $?; waitpid $wp, 0; die 'git exited with status ' . ($gst >> 8) . "\n" if $gst;
  my @l = split /\n/, $buf, -1; pop @l if @l && $l[-1] eq '';
  die 'git gave ' . scalar(@l) . ' answers for ' . scalar(@specs) . " specs\n" unless @l == @specs;
  my @r;
  for my $l (@l) {
    if ($l =~ /^([0-9a-f]{40}|[0-9a-f]{64}) (\w+) \d+$/) { push @r, {sha => $1, type => $2} }
    elsif ($l =~ / missing$/) { push @r, undef }
    elsif ($l =~ / ambiguous$/) { push @r, 'ambiguous' }
    else { die "unexpected answer from git\n" }
  }
  return @r;
}
my %FAM_WHAT = (commit => 'a commit', history => 'the commit history', blob => 'a git blob', tree => 'a git tree', compare => 'a comparison', branch => 'a branch head', archive => 'a source archive');
sub pct_dec { my ($s, $q) = @_; $s //= ''; $s =~ tr/+/ / if $q; $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/ge; return $s }
sub pct_enc { my $s = shift // ''; utf8::encode($s) if utf8::is_utf8($s); $s =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X', ord $1)/ge; return $s }
sub ref_ok { my $r = shift; return 0 unless defined $r && length($r) && length($r) <= 255; return 0 if $r =~ m{^[-/.]|[/.]$|//|\.\.|\@\{|\.lock(?:/|$)}; return $r =~ m{^[\w./+@#,=-]+$} ? 1 : 0 }
sub shq { my $s = shift; return $s =~ m{^[\w./@%+=,:-]+$} ? $s : "'" . ($s =~ s/'/'\\''/gr) . "'" }
sub query_of { my $q = shift // ''; my %h; for my $kv (split /&/, $q) { my ($k, $v) = split /=/, $kv, 2; $k = pct_dec($k, 1); $h{$k} = pct_dec($v // '', 1) unless exists $h{$k} } return \%h }
sub gh_family {   # what a GitHub URL or API path asks for, when it is one of the reads rule 1 covers; undef for anything else (a sub-resource, a list, an empty ref)
  my $u = shift // '';
  my ($org, $repo, $rest, $q, $web);
  if ($u =~ m{^(?:(?:https?://)?api\.github\.com)?/?repos/([\w.-]+)/([\w.-]+)/([^?#]*)(?:\?([^#]*))?(?:#.*)?$}i) { ($org, $repo, $rest, $q) = ($1, $2, $3, $4) }
  elsif ($u =~ m{^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)/([\w.-]+)/(commit|commits|compare|archive|tarball|zipball)/([^?#]*)(?:\?[^#]*)?(?:#.*)?$}i) { ($org, $repo, $web, $rest) = ($1, $2, lc $3, $4) }
  elsif ($u =~ m{^(?:https?://)?codeload\.github\.com/([\w.-]+)/([\w.-]+)/(?:legacy\.)?(tar\.gz|zip)/([^?#]*)(?:\?[^#]*)?(?:#.*)?$}i) { ($org, $repo, $web, $rest) = ($1, $2, (lc($3) eq 'zip' ? 'zipball' : 'tarball'), $4) }   # where an archive link leads
  else { return undef }
  my %f = (org => $org, repo => $repo, refs => [], path => '', rec => 0, op => '...', ext => '', multi => 0, default => 0);
  my $Q = query_of($q);
  my $pair = sub {   # A...B or A..B, with the fork form owner:branch left to GitHub
    my $x = shift; my ($l, $op, $r) = $x =~ /^(.+?)(\.{2,3})(.+)$/ or return undef;
    ($l, $r) = (pct_dec($l), pct_dec($r)); return undef if $l =~ /:/ || $r =~ /:/;
    @f{qw(fam op refs)} = ('compare', $op, [$l, $r]); return 1;
  };
  if ($web) {
    if ($web eq 'commit') { $rest =~ m{^([^/]+?)(?:\.(diff|patch))?/?$} or return undef; $f{ext} = $2 // ''; @f{qw(fam refs)} = ('commit', [pct_dec($1)]) }
    elsif ($web eq 'commits') { my ($r0, @pp) = split m{/}, $rest, -1; return undef unless defined $r0 && length $r0; pop @pp while @pp && $pp[-1] eq ''; @f{qw(fam refs path multi)} = ('history', [pct_dec($r0)], pct_dec(join '/', @pp), scalar @pp ? 1 : 0) }
    elsif ($web eq 'archive') { my ($x, $fx) = $rest =~ m{^(.+?)\.(zip|tar\.gz)$}i or return undef; @f{qw(fam refs fmt)} = ('archive', [pct_dec($x)], lc $fx) }   # a source archive: archive/REF.zip or archive/REF.tar.gz
    elsif ($web eq 'tarball' || $web eq 'zipball') { (my $x = $rest) =~ s{/+$}{}; return undef unless length $x; @f{qw(fam refs fmt)} = ('archive', [pct_dec($x)], $web eq 'zipball' ? 'zip' : 'tar.gz') }
    else { my $x = $rest; $f{ext} = $x =~ s/\.(diff|patch)$// ? $1 : ''; $pair->($x) or return undef }
  }
  elsif ($rest eq 'commits') {
    $f{fam} = 'history'; $f{path} = $Q->{path} // '';
    if (exists $Q->{sha}) { return undef unless length $Q->{sha}; $f{refs} = [$Q->{sha}] } else { $f{refs} = ['HEAD']; $f{default} = 1 }
  }
  elsif ($rest =~ m{^commits/(.+)$}) {
    my $x = $1; return undef if $x =~ m{(?:^|/)(?:status|statuses|check-runs|check-suites|comments|pulls|branches-where-head)/?$} || $x =~ m{//|/$};
    @f{qw(fam refs)} = ('commit', [pct_dec($x)]);
  }
  elsif ($rest =~ m{^git/commits/([0-9a-f]{40})$}i) { @f{qw(fam refs)} = ('commit', [lc $1]) }
  elsif ($rest =~ m{^git/blobs/([0-9a-f]{40})$}i) { @f{qw(fam refs)} = ('blob', [lc $1]) }
  elsif ($rest =~ m{^git/trees/(.+)$}) { my $x = $1; return undef if $x =~ m{//|/$}; @f{qw(fam refs rec)} = ('tree', [pct_dec($x)], (exists $Q->{recursive} ? 1 : 0)) }
  elsif ($rest =~ m{^compare/(.+)$}) { $pair->($1) or return undef }
  elsif ($rest =~ m{^branches/(.+)$}) { my $x = $1; return undef if $x =~ m{//|/$} || $x =~ m{(?:^|/)(?:protection(?:/.*)?|rename|merge-upstream)$}; @f{qw(fam refs)} = ('branch', [pct_dec($x)]) }
  elsif ($rest =~ m{^git/refs?/heads/(.+)$}) { my $x = $1; return undef if $x =~ m{//|/$}; @f{qw(fam refs)} = ('branch', [pct_dec($x)]) }
  elsif ($rest =~ m{^(tar|zip)ball(?:/(.*))?$}) { my ($t, $x) = ($1, $2 // ''); $x =~ s{/+$}{}; return undef if $x =~ m{//}; @f{qw(fam refs fmt default)} = ('archive', [length $x ? pct_dec($x) : 'HEAD'], $t eq 'zip' ? 'zip' : 'tar.gz', length $x ? 0 : 1) }   # no ref: the default branch
  else { return undef }
  return undef unless $f{fam};
  for my $r (@{$f{refs}}) { next if ref_ok($r); $f{bad} = $r; last }
  $f{bad} = $f{path} if !$f{bad} && $f{path} =~ /[\x00-\x1f\x7f]/;
  return \%f;
}
sub fam_cands {   # the spellings to try for one ref, in order: [spec, kind, what to show]. Branches are read as origin/NAME, never a local branch (it can hold unpushed commits)
  my ($ref, $peel, $branch_only) = @_; my $pe = length $peel ? "^{$peel}" : '';
  return ([lc($ref) . $pe, 'sha', lc $ref], ($pe ? ([lc $ref, 'any', lc $ref]) : ())) if $ref =~ /^[0-9a-f]{40}$/i;   # 'any': the object without the peel, to tell "not in the clone" from "not a commit"
  return (['refs/remotes/origin/HEAD' . $pe, 'branch', 'origin/HEAD']) if $ref eq 'HEAD';
  return (["refs/remotes/origin/$1$pe", 'branch', "origin/$1"]) if $ref =~ m{^(?:refs/)?heads/(.+)$};
  return (["refs/tags/$1$pe", 'tag', "refs/tags/$1"]) if $ref =~ m{^(?:refs/)?tags/(.+)$} && !$branch_only;
  my @c = (["refs/remotes/origin/$ref$pe", 'branch', "origin/$ref"]);
  return @c if $branch_only;
  push @c, ["refs/tags/$ref$pe", 'tag', "refs/tags/$ref"];
  push @c, [lc($ref) . $pe, 'abbr', lc $ref] if $ref =~ /^[0-9a-f]{7,39}$/i;
  return @c;
}
sub fam_cmd {   # the local command that gives the same answer; @d is what to call each ref
  my ($f, $p, @d) = @_; my $fam = $f->{fam};
  return "git -C $p show" . ($f->{ext} ? '' : ' --stat') . " $d[0]" if $fam eq 'commit';
  return "git -C $p log $d[0]" . (length $f->{path} ? ' -- ' . shq($f->{path}) : '') if $fam eq 'history';
  return "git -C $p cat-file -p $d[0]" if $fam eq 'blob';
  return "git -C $p ls-tree" . ($f->{rec} ? ' -r' : '') . " $d[0]" if $fam eq 'tree';
  return "git -C $p rev-parse $d[0]" if $fam eq 'branch';
  return "git -C $p archive --format=$f->{fmt} $d[0] (or read its files with git -C $p ls-tree -r $d[0] and git -C $p show $d[0]:<path>)" if $fam eq 'archive';
  my $o = $f->{op};
  return "git -C $p log $d[0]$o$d[1] and git -C $p diff $d[0]$o$d[1]" . ($o eq '...' ? " (the API lists only the head side's commits: git -C $p log $d[0]..$d[1])" : '');
}
sub fam_fetch { my ($p, @n) = @_; my @b = grep { $_ ne 'HEAD' && !/^[0-9a-f]{7,40}$/i && m{^[\w./-]+$} } @n; return "git -C $p fetch origin" . (@b ? ' ' . join(' ', @b) : '') }   # the sanctioned refresh (T3)
sub family_local_deny {
  my ($u, $opt) = @_;
  return undef if $opt && $opt->{skip};
  my $f = gh_family($u) or return undef;
  my $p = clone_path($f->{org}, $f->{repo}) or return undef;
  my $ov = ($REPLAY && $IN) ? $PRES{$IN->{tool_use_id} // ''} : undef;
  return undef if defined $ov && $ov eq 'artifact';
  return undef unless r1_time_ok();
  my $r = eval { fam_decide($f, $p) };
  if ($@) { (my $e = $@) =~ s/\s+$//; note_error("rule 1: clone check failed for $f->{org}/$f->{repo} ($f->{fam}), the call is allowed: " . clip($e, 200)); return undef }
  return $r;
}
sub fam_decide {
  my ($f, $p) = @_; my $fam = $f->{fam}; my @refs = @{$f->{refs}};
  if (defined $f->{bad}) { (my $bad = clip($f->{bad}, 80)) =~ s/[^\x20-\x7e]/?/g; note_error("rule 1: unparseable ref in a $fam call for $f->{org}/$f->{repo}, the call is allowed: $bad"); return undef }
  my $peel = $fam eq 'tree' ? 'tree' : $fam eq 'blob' ? '' : 'commit';
  my (@specs, @own);
  for my $i (0 .. $#refs) { for my $c (fam_cands($refs[$i], $peel, $fam eq 'branch')) { push @specs, $c->[0]; push @own, [$i, $c] } }
  my @ans = clone_probe($p, @specs); my (@got, @any);
  for my $k (0 .. $#specs) {
    my ($i, $c) = @{$own[$k]}; my $an = $ans[$k];
    next if $got[$i];
    return undef if defined $an && !ref $an;   # an ambiguous abbreviation: the clone can't say, so the call goes through
    next unless ref $an;
    if ($c->[1] eq 'any' || $an->{type} ne ($peel || 'blob')) { $any[$i] = 1; next }   # there, but not a commit (or tree, or blob): GitHub will say so, the clone can't help
    my $kind = $c->[1]; $kind = 'branch' if $kind eq 'abbr' && $fam ne 'tree' && index($an->{sha}, lc $refs[$i]) != 0;
    $kind = 'sha' if $kind eq 'abbr';
    $got[$i] = {kind => $kind, disp => ($kind eq 'sha' && $c->[1] eq 'abbr' ? lc $refs[$i] : $c->[2]), sha => $an->{sha}, name => ($kind eq 'branch' ? ($c->[2] =~ s{^origin/}{}r) : '')};
  }
  my $state = '(HEAD ' . head_sha($p) . ', ' . fetch_age($p) . ')';
  my $what = $FAM_WHAT{$fam}; my $who = "$f->{org}/$f->{repo}";
  my @miss = grep { !$got[$_] } 0 .. $#refs;
  if (@miss) {
    return undef if $f->{multi} || grep { $any[$_] || $refs[$_] =~ m{/} } @miss;   # a ref with a slash (or a page path that may hold one) may be a sub-resource this rule doesn't know: any doubt is a plain allow
    my @d = map { $got[$_] ? $got[$_]{disp} : ((fam_cands($refs[$_], $peel, $fam eq 'branch'))[0])->[2] } 0 .. $#refs;
    my $fetch = fam_fetch($p, grep { $_ =~ /^[\w.-]+$/ } map { $refs[$_] } @miss);
    $fetch = "git -C $p fetch origin" if grep { $refs[$_] =~ /^[0-9a-f]{7,40}$/i } @miss;
    return {soft => 1, key => $who, tag => "$fam/missing", msg => "this reads $what of $who from GitHub; the repo is cloned at $p $state, but " . join(' and ', map { $refs[$_] } @miss)
      . " is not in the clone yet. If you will read more than this one item, run $fetch once (one external call) and then use " . fam_cmd($f, $p, @d) . ' locally. '
      . 'If you need only this item, run the same call again: this hint is shown once per repo per session.'};
  }
  my $pinned = !grep { $_->{kind} ne 'sha' } @got;
  my $fetch = fam_fetch($p, map { $_->{name} } grep { $_->{kind} eq 'branch' } @got);
  my $btag = $f->{default} ? 'default' : (grep { $_->{kind} eq 'branch' } @got) ? 'branch' : 'tag';
  my $msg = "this reads $what of $who from GitHub, and the local clone at $p already has it $state. Read it locally instead: " . fam_cmd($f, $p, map { $_->{disp} } @got) . '.'
    . ($pinned ? ' A pinned commit or object SHA never changes, so the clone is current for it.' : " If the clone may be behind the remote for this task, refresh it once with $fetch (one external call), then read it locally.");
  return {hard => 1, tag => "$fam/sha", msg => $msg} if $pinned;   # a pinned SHA (or a call of SHAs only) stays a block; a call that names a branch, tag or HEAD, with or without a SHA, is a name
  return name_hint($f->{org}, $f->{repo}, "$fam/$btag", $msg);
}
sub fetch_sha_deny {   # git fetch of commits the clone already has: nothing to fetch
  my ($top, $w, $args) = @_;
  return undef unless defined $top && -e "$top/.git";
  return undef if grep { /^(?:--all|--tags|-t|--prune|-p|--unshallow|--multiple|--stdin|--refetch|--depth(?:=.*)?|--deepen(?:=.*)?|--shallow-since(?:=.*)?|--shallow-exclude(?:=.*)?)$/ } @$w;
  my @pos = @$args; my $sha = qr/^\+?([0-9a-f]{40})(?::(\S+))?$/i;
  shift @pos if @pos && $pos[0] !~ $sha;   # the remote
  return undef unless @pos && !grep { $_ !~ $sha } @pos;
  my (@s, @dst); for my $x (@pos) { $x =~ $sha; my ($sh, $to) = (lc $1, $2); push @s, $sh; push @dst, [$sh, $to] if defined $to && $to =~ m{^refs/} }
  return undef unless r1_time_ok();
  my $r = eval { my @a = clone_probe($top, map { "$_^{commit}" } @s); (grep { !(ref $_ && $_->{type} eq 'commit') } @a) ? 0 : 1 };
  if ($@) { (my $e = $@) =~ s/\s+$//; note_error("rule 1: clone check failed for a fetch in $top, the call is allowed: " . clip($e, 200)); return undef }
  return undef unless $r;
  my $state = '(HEAD ' . head_sha($top) . ', ' . fetch_age($top) . ')';
  return {hard => 1, tag => 'fetch/sha', msg => 'this fetches ' . (@s > 1 ? 'commits' : 'a commit') . " from GitHub that the local clone at $top already has $state. Read " . (@s > 1 ? 'them' : 'it') . ' locally instead: '
    . join(' and ', map { "git -C $top show --stat $_" } @s) . '. A commit SHA never changes, so there is nothing newer to fetch.'
    . (@dst ? ' To keep a ref at it, no network is needed: ' . join(' and ', map { "git -C $top update-ref $_->[1] $_->[0]" } @dst) . '.' : '')};
}
sub gql_url { return url_norm(shift // '') =~ m{\Ahttps?://api\.github\.com/graphql/?(?:[?#]|\z)}i ? 1 : 0 }   # GitHub's GraphQL endpoint
my %CURL_ARG = map { $_ => 1 } split //, 'AbcCdDeEFHKmoPQrtTuUwxXyYz';   # curl's short options that take a value, attached or as the next word
sub curl_query {   # what curl adds to the URL's query string: the -d fields when -G (--get) is given, and --url-query fields in any case: (-G given, the query text). A field read from a file is left out
  my $a = shift; my ($get, @d, @u) = (0);
  for (my $i = 0; $i < @$a; $i++) {
    my $o = $a->[$i];
    if ($o eq '--get') { $get = 1 }
    elsif ($o =~ /\A--(data|data-ascii|data-binary|data-raw|data-urlencode|url-query)(?:=(.*))?\z/s) { my ($k, $v) = ($1, defined $2 ? $2 : $a->[++$i]); push @{$k eq 'url-query' ? \@u : \@d}, [$k, $v] if defined $v }
    elsif ($o =~ /\A-([^-].*)\z/s) {
      my @ch = split //, $1;
      for my $j (0 .. $#ch) {
        if ($ch[$j] eq 'G') { $get = 1; next }
        next unless $CURL_ARG{$ch[$j]};
        my $rest = join('', @ch[$j + 1 .. $#ch]); my $v = length $rest ? $rest : $a->[++$i];
        push @d, ['data', $v] if $ch[$j] eq 'd' && defined $v; last;
      }
    }
  }
  my @q;
  for my $x (($get ? @d : ()), @u) {
    my ($k, $v) = @$x;
    if ($k =~ /\A(?:data|data-ascii|data-binary)\z/) { push @q, $v unless $v =~ /\A\@/ }
    elsif ($k eq 'data-raw') { push @q, $v }
    elsif ($k eq 'url-query' && $v =~ /\A\+(.*)\z/s) { push @q, $1 }   # +: sent as written
    elsif ($v =~ /\A([^=\@]*)=(.*)\z/s) { push @q, (length $1 ? "$1=" : '') . pct_enc($2) }   # name=content or =content: the content URL-encoded
    elsif ($v !~ /\@/) { push @q, pct_enc($v) }
  }
  return ($get, join('&', grep { length } @q));
}
sub curl_body {   # the one body a curl command sends (-d, --data, --data-raw, --data-binary, --data-ascii, --json), as typed or read from the file @FILE names when the guard can read it; undef for none, for several, or for one it can't read
  my ($a, $cwd) = @_; my @b;
  for (my $i = 0; $i < @$a; $i++) {
    my $o = $a->[$i];
    if ($o =~ /\A--(data|data-raw|data-binary|data-ascii|json)(?:=(.*))?\z/s) { push @b, [$1, defined $2 ? $2 : $a->[++$i]] }
    elsif ($o =~ /\A-d(.*)\z/s) { push @b, ['data', length $1 ? $1 : $a->[++$i]] }
    elsif ($o =~ /\A--data-urlencode(?:=|\z)/ || $o =~ /\A-[A-Za-z]+d/) { return undef }   # a body it does not read as typed
  }
  return undef unless @b == 1 && defined $b[0][1];
  if ($b[0][0] ne 'data-raw' && $b[0][1] =~ /\A@(.*)\z/s) {   # @FILE: curl sends the file (review G22-3); -d, --data and --data-ascii drop its line breaks
    my $f = $1; return undef if !length $f || $f eq '-' || !defined $cwd;
    my $t = readable_text(abspath($f, $cwd)) // return undef;
    $t =~ s/[\r\n]+//g if $b[0][0] =~ /\A(?:data|data-ascii)\z/;
    return $t;
  }
  return $b[0][1];
}
sub gql_lex {   # GraphQL tokens: [n, name], [s, string], [i, number], [p, punctuator]; undef for text it does not read (a block string, a character GraphQL does not have, a very long query)
  my $s = shift // ''; return undef if length($s) > 65536;
  my %E = ('"' => '"', '\\' => '\\', '/' => '/', b => "\b", f => "\f", n => "\n", r => "\r", t => "\t"); my @t;
  pos($s) = 0;
  while (pos($s) < length $s) {
    next if $s =~ /\G(?:[\s,]+|#[^\n\r]*)/gc;
    return undef if $s =~ /\G"""/gc;
    if ($s =~ /\G"((?:[^"\\\n\r]|\\(?:["\\\/bfnrt]|u[0-9A-Fa-f]{4}))*)"/gc) { (my $v = $1) =~ s/\\(?:u([0-9A-Fa-f]{4})|(.))/defined $1 ? chr(hex $1) : $E{$2}/ge; push @t, ['s', $v]; next }
    if ($s =~ /\G(\.\.\.|[!\$&():=\@\[\]{|}])/gc) { push @t, ['p', $1]; next }
    if ($s =~ /\G([_A-Za-z][_0-9A-Za-z]*)/gc) { push @t, ['n', $1]; next }
    if ($s =~ /\G(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/gc) { push @t, ['i', $1]; next }
    return undef;
  }
  return \@t;
}
sub gql_reads {   # the git objects a GitHub GraphQL query reads, when that is all it asks for: [[owner, name, 'expression' or 'oid', value], ...]; undef for any other query (a mutation, a fragment, a directive, a field a clone does not hold, a value it can't know)
  my ($q, $vars) = @_; $vars ||= {};
  my $t = gql_lex($q) or return undef; my ($i, %def, @reads) = (0);
  my $is = sub { my ($k, $v) = @_; my $x = $t->[$i] or return 0; return ($x->[0] eq $k && (!defined $v || $x->[1] eq $v)) ? 1 : 0 };
  my $take = sub { return undef unless $is->(@_); return $t->[$i++][1] };
  my $val; $val = sub {   # [text] for a string or a variable set to one, [] for any other value, undef for a value it can't read
    my $dp = shift; return undef if $dp > 8;
    return [$t->[$i++][1]] if $is->('s');
    if (defined $take->('p', '$')) { my $n = $take->('n') // return undef; my $v = exists $vars->{$n} ? $vars->{$n} : $def{$n}; return (defined $v && !ref $v) ? [$v] : undef }
    return [] if defined($take->('i')) || defined($take->('n'));
    if (defined $take->('p', '[')) { until (defined $take->('p', ']')) { $val->($dp + 1) or return undef } return [] }
    if (defined $take->('p', '{')) { until (defined $take->('p', '}')) { (defined $take->('n') && defined $take->('p', ':') && $val->($dp + 1)) or return undef } return [] }
    return undef;
  };
  my $args = sub {   # (name: value ...) as {name => value}
    my %a; return \%a unless defined $take->('p', '(');
    until (defined $take->('p', ')')) { my $n = $take->('n') // return undef; defined $take->('p', ':') or return undef; my $v = $val->(0) or return undef; return undef if exists $a{$n}; $a{$n} = $v }
    return \%a;
  };
  my $sel; $sel = sub {   # one selection set: top (repository only), repo (object only), obj (fields a clone holds); the number of selections, 0 for a set it does not read
    my ($lvl, $o, $dp) = @_; return 0 if $dp > 16 || !defined $take->('p', '{'); my $n = 0;
    until (defined $take->('p', '}')) {
      if (defined $take->('p', '...')) {   # an inline fragment (a named one is not read)
        if (defined $take->('n', 'on')) { my $ty = $take->('n') // return 0; return 0 unless $lvl eq 'obj' && $ty =~ /\A(?:Blob|Commit|Tree|Tag|GitObject)\z/ }
        $sel->($lvl, $o, $dp + 1) or return 0; $n++; next;
      }
      my $f = $take->('n') // return 0; $f = $take->('n') // return 0 if defined $take->('p', ':');   # an alias
      my $a = $args->() or return 0; return 0 if $is->('p', '@');   # a directive
      if ($f eq '__typename') { return 0 if %$a }
      elsif ($lvl eq 'top') {
        return 0 unless $f eq 'repository' && $a->{owner} && $a->{name} && @{$a->{owner}} && @{$a->{name}} && !grep { !/\A(?:owner|name|followRenames)\z/ } keys %$a;
        $sel->('repo', [$a->{owner}[0], $a->{name}[0]], $dp + 1) or return 0;
      }
      elsif ($lvl eq 'repo') {
        my ($k) = keys %$a; return 0 unless $f eq 'object' && keys(%$a) == 1 && $k =~ /\A(?:expression|oid)\z/ && @{$a->{$k}};
        my $rd = [@$o, $k, $a->{$k}[0]]; push @reads, $rd; $sel->('obj', $rd, $dp + 1) or return 0;   # the object read rides along, for a field that reads a path in it
      }
      elsif ($f eq 'file') {   # Commit.file(path:): the file at that commit, read first so its message is the one given (review G22-2)
        return 0 unless @$o == 4 && keys(%$a) == 1 && $a->{path} && @{$a->{path}};
        my ($ow, $nm, $k, $v) = @$o; my $rev = $k eq 'oid' ? $v : $v !~ /:/ ? $v : undef;
        return 0 unless defined $rev;
        my $fr = [$ow, $nm, 'expression', "$rev:$a->{path}[0]"]; unshift @reads, $fr;
        if ($is->('p', '{')) { $sel->('obj', $fr, $dp + 1) or return 0 }
      }
      else { return 0 unless $GQL_OBJ{$f}; if ($is->('p', '{')) { $sel->('obj', $o, $dp + 1) or return 0 } }
      $n++;
    }
    return $n;
  };
  if (defined $take->('n', 'query')) {   # query NAME (\$var: Type = default ...) { ... }
    $take->('n');
    if (defined $take->('p', '(')) {
      until (defined $take->('p', ')')) {
        defined $take->('p', '$') or return undef; my $n = $take->('n') // return undef; defined $take->('p', ':') or return undef;
        my $ty = 0; while ($is->('n') || $is->('p', '[') || $is->('p', ']') || $is->('p', '!')) { $i++; $ty++ } return undef unless $ty;
        if (defined $take->('p', '=')) { my $v = $val->(0) or return undef; $def{$n} = $v->[0] if @$v }
      }
    }
  }
  return undef unless $is->('p', '{') && $sel->('top', undef, 0) && $i == @$t && @reads;   # one query and nothing after it (a second operation or a fragment is not read)
  return \@reads;
}
sub graphql_local_deny {   # rule 1 for a GitHub GraphQL query that reads only git objects: each object is judged as the REST read of it (REV:PATH as the contents API, REV as the commits API, an object id as a commit, tree or blob); a block wins over a hint
  my ($q, $vars) = @_;
  my $r = gql_reads($q, $vars) or return undef;
  my @dn;
  for my $x (@$r) {
    my ($o, $n, $k, $v) = @$x;
    next unless $o =~ /\A[\w.-]+\z/ && $n =~ /\A[\w.-]+\z/;
    my @u;
    if ($k eq 'oid') { @u = map { "repos/$o/$n/git/$_/" . lc $v } qw(commits trees blobs) if sha40($v) }
    elsif ($v =~ m{\A([\w./-]+):((?:[\w.-][\w./-]*)?)\z}) { @u = ("repos/$o/$n/contents/$2?ref=" . pct_enc($1)) }
    elsif ($v =~ m{\A[\w./-]+\z}) { @u = ("repos/$o/$n/commits/" . pct_enc($v)) }
    for my $u (@u) { my $d = github_local_deny($u); if (defined $d) { push @dn, $d; last } }
  }
  my ($deny) = ((grep { !ref $_ || $_->{hard} } @dn), @dn);
  return $deny;
}
sub graphql_json_deny {   # a GraphQL request body ({"query": ..., "variables": {...}}) sent to GitHub: rule 1 for the git objects it reads
  my $b = shift; return undef unless defined $b && $b =~ /\A\s*\{/;
  my $j = eval { JSON::PP->new->decode($b) }; return undef unless ref $j eq 'HASH' && defined $j->{query} && !ref $j->{query};
  my $v = $j->{variables}; return undef if defined $v && ref $v ne 'HASH';
  return graphql_local_deny($j->{query}, $v || {});
}
sub net_writes {   # curl or wget flags that make a call a write (a method other than GET or HEAD, or a body): the read rules don't apply to it
  my ($b, $a) = @_;
  return 1 unless $b eq 'curl' || $b eq 'wget';   # other clients take the method as a bare word or imply POST from key=value items: treat them as possible writes
  my ($get) = $b eq 'curl' ? curl_query($a) : (0);   # curl -G: the -d fields go in the query string of a GET, not in a body
  for my $i (0 .. $#$a) {
    my $o = $a->[$i]; my $v = $a->[$i + 1] // '';
    if ($b eq 'curl') {
      return 1 if $o =~ /^(?:-X|--request)$/ && uc($v) !~ /^(?:GET|HEAD)$/;
      return 1 if $o =~ /^-X(.+)$/ && uc($1) !~ /^(?:GET|HEAD)$/;
      return 1 if $o =~ /^--request=(.+)$/ && uc($1) !~ /^(?:GET|HEAD)$/;
      return 1 if $o =~ /^--(?:form(?:-string)?|upload-file|json)(?:=|$)/ || (!$get && $o =~ /^--data(?:-[\w]+)?(?:=|$)/);
      return 1 if $o =~ /^-[A-Za-z]*[FT][A-Za-z]*$/ || (!$get && $o =~ /^-[A-Za-z]*d[A-Za-z]*$/);
    } else {
      return 1 if $o =~ /^--method$/ && uc($v) !~ /^(?:GET|HEAD)$/;
      return 1 if $o =~ /^--method=(.+)$/ && uc($1) !~ /^(?:GET|HEAD)$/;
      return 1 if $o =~ /^--(?:post-data|post-file|body-data|body-file)(?:=|$)/;
    }
  }
  return 0;
}
my $GH_ONLY = qr/\b(?:protected|protection|verification|verified|html_url|node_id|avatar_url|comment_count|check_runs?|required_status_checks)\b|\.(?:author|committer)\.(?:login|id|type|site_admin)\b/;   # data a clone doesn't hold
my %GH_MUT = (pr => qr/^(?:create|merge|comment|review|edit|close|reopen|ready|lock|unlock|update-branch)$/, issue => qr/^(?:create|comment|edit|close|reopen|delete|transfer|lock|unlock|pin|unpin)$/,
  run => qr/^(?:rerun|cancel|delete)$/, workflow => qr/^(?:run|enable|disable)$/, release => qr/^(?:create|edit|upload|delete)$/,
  repo => qr/^(?:create|edit|delete|fork|rename|archive|unarchive|sync)$/, label => qr/^(?:create|edit|delete|clone)$/);
sub gh_placeholders {   # what gh api puts for {owner}, {repo} and {branch}: GH_REPO when it is set (then {branch} is gh's error), else the clone at the working folder, its first GitHub remote in gh's order (upstream, github, origin, then any other) and its checked-out branch; a value the guard can't know is undef
  my $ctx = shift; my %f;
  my $env = exists $ctx->{xenv}{GH_REPO} ? $ctx->{xenv}{GH_REPO} : $ENV{GH_REPO};
  return \%f if exists $ctx->{xenv}{GH_REPO} && !defined $env;   # set on the line from something built at run time
  if (defined $env && length $env) { @f{qw(owner repo)} = ($1, $2) if $env =~ m{\A(?:(?:https?://)?(?:www\.)?github\.com/)?([\w.-]+)/([\w.-]+?)(?:\.git)?/?\z}i; return \%f }
  my $top = git_top($ctx->{cwd}) // return \%f;
  my $rm = git_remote_urls($top); my %by;
  for my $n (keys %$rm) { my ($u) = grep { m{github\.com}i } @{$rm->{$n}}; next unless defined $u; my @or = gh_repo_from_url($u); $by{$n} = \@or if @or }
  my ($first) = grep { $by{$_} } qw(upstream github origin);
  my %d = map { lc("$_->[0]/$_->[1]") => $_ } (defined $first ? ($by{$first}) : (map { $by{$_} } sort keys %by));
  @f{qw(owner repo)} = @{(values %d)[0]} if keys %d == 1;   # other remotes that name different repos: which one gh takes is not fixed
  ($f{branch}) = (slurp("$top/.git/HEAD", 200) // '') =~ m{\Aref:\s*refs/heads/(\S+)\s*\z};
  return \%f;
}
sub gh_cmd {
  my ($w, $ctx) = @_; my @w = @$w; shift @w;
  my $repo_flag = grep { /^(?:-R|--repo)(?:=|$)/ } @w;
  my @lead; while (@w && $w[0] =~ /^-/) { my $o = shift @w; push @lead, $o; push @lead, shift(@w) if $o =~ /^(?:-R|--repo|--hostname)$/ && @w }
  return if !@w || grep { /^(?:--help|-h|--version)$/ } @w;
  my $s = $w[0]; my $s2 = $w[1] // '';
  return if $s =~ /^(?:help|version|completion|config|alias|environment|reference)$/;
  return if $s =~ /^(?:extension|ext)$/ && $s2 !~ /^(?:install|upgrade|browse|search|exec)$/;
  return if $s eq 'auth' && $s2 =~ /^(?:token|setup-git|switch)$/;
  my $deny;
  if ($s eq 'repo' && $s2 eq 'clone' && defined $w[2]) { $deny = clone_deny($w[2]) }
  my ($state, $mut) = (0, 0);   # state: may repeat after state_minutes; mut: a change that lets state calls run again (T1)
  if ($s eq 'api') {
    my ($method, @fl, $unk, $inf);   # @fl: the -f and -F fields, as [key=value, 1 for -F]; $unk: a body or a field the guard can't read (--input, -F key=@file); $inf: the --input file
    for (my $i = 1; $i <= $#w; $i++) {
      my $x = $w[$i];
      if ($x =~ /^(?:-X|--method)$/) { $method = uc($w[++$i] // '') }
      elsif ($x =~ /^--method=(.+)$/s || $x =~ /^-X(.+)$/s) { $method = uc $1 }
      elsif ($x =~ /^(?:-f|-F|--raw-field|--field)$/) { push @fl, [$w[++$i] // '', ($x eq '-F' || $x eq '--field') ? 1 : 0] }
      elsif ($x =~ /^--(raw-)?field=(.*)$/s) { push @fl, [$2, defined $1 ? 0 : 1] }
      elsif ($x =~ /^-([fF])(.+)$/s) { push @fl, [$2, $1 eq 'F' ? 1 : 0] }
      elsif ($x =~ /^--input(?:=(.*))?$/s) { $unk = 1; $inf = defined $1 ? $1 : $w[++$i] }
    }
    my ($ep) = grep { my $n = url_norm($_); $n =~ m{^/?repos/} || $n =~ m{^https?://api\.github\.com/repos/}i } @w[1 .. $#w];   # the endpoint, as a path or as a full API URL
    my ($known, $phs) = (1, undef);
    my $fill = sub {   # gh fills {owner}, {repo} and {branch} (also :owner, :repo and :branch) in the endpoint and in -F values; one the guard can't fill leaves the read unknown
      my $t = shift; return $t unless $t =~ /\{(?:owner|repo|branch)\}|:(?:owner|repo|branch)\b/;
      $phs //= gh_placeholders($ctx);
      $t =~ s{\{(owner|repo|branch)\}|:(owner|repo|branch)\b}{ my $k = defined $1 ? $1 : $2; defined $phs->{$k} ? $phs->{$k} : do { $known = 0; '{' . $k . '}' } }ge;
      return $t;
    };
    my ($epn, $epq);   # the endpoint with its host dropped and its placeholders filled; and as GitHub gets it, with an explicit GET's fields in its query string (undef when that can't be known)
    if (defined $ep) {
      ($epn = url_norm($ep)) =~ s{^https?://api\.github\.com/}{}i; $epn = $fill->($epn); $epq = $epn;
      if (@fl && ($method // '') eq 'GET') {   # gh sends the fields of a GET as its query string
        my @q;
        for my $f (@fl) {
          my ($k, $v) = split /=/, $f->[0], 2;
          if (!defined $v || ($f->[1] && $v =~ /^@/)) { $unk = 1; last }   # a field with no value is gh's error; -F key=@file (or @- for stdin) is read when it runs
          push @q, [$k, $f->[1] ? $fill->($v) : $v];
        }
        $epq .= ($epq =~ /\?/ ? '&' : '?') . join('&', map { pct_enc($_->[0]) . '=' . pct_enc($_->[1]) } sort { $a->[0] cmp $b->[0] } @q) if @q && !$unk;
      }
      $epq = undef if !$known || $unk;
    }
    my $get = ($method // ((@fl || $unk) ? 'POST' : 'GET')) eq 'GET';   # fields make it a POST unless the method is given
    $deny = github_local_deny($epq, (grep { $_ ne $ep && /$GH_ONLY/ } @w[1 .. $#w]) ? {skip => 1} : undef) if defined $epq && $get && !$ctx->{infile};
    if (!defined $ep && $get && !@fl && !$unk && !$ctx->{infile}) {   # gh api sends a full URL as it is written, so a raw, blob or other GitHub content URL given to it is that read (review G13-2)
      my ($fu) = grep { m{://} && github_url($_) && url_norm($_) !~ m{\Ahttps?://api\.github\.com(?:[/?#]|\z)}i } @w[1 .. $#w];
      $deny = github_local_deny($fu, (grep { $_ ne $fu && /$GH_ONLY/ } @w[1 .. $#w]) ? {skip => 1} : undef) if defined $fu;
    }
    if (grep { $_ eq 'graphql' } @w[1 .. $#w]) {   # GraphQL: a read unless it holds a mutation; a query that reads only git objects gets rule 1, from its -f and -F fields (query, and the variables)
      $state = 1; $mut = (grep { /\bmutation\b/ } @w) ? 1 : 0;
      my $ftext = sub { my $f = shift; return undef if !defined $f || !length $f || $f eq '-'; return readable_text(abspath($f, $ctx->{cwd})) };   # a file gh reads when it runs, read now when the guard can (review G22-3)
      if (!$mut && defined $inf) {   # --input FILE: the request body, {"query": ..., "variables": {...}}
        my $bt = $ftext->($inf);
        if (defined $bt) { $mut = 1 if $bt =~ /\bmutation\b/; $deny = graphql_json_deny($bt) if !$mut && !@fl && $known }
      }
      elsif (!$mut && !$unk) {
        my ($q, %v);
        for my $f (@fl) {
          my ($k, $x) = split /=/, $f->[0], 2; next unless defined $x;
          if ($f->[1] && $x =~ /^@(.*)\z/s) { my $t = $k eq 'query' ? $ftext->($1) : undef; if (defined $t) { $q = $t; $mut = 1 if $t =~ /\bmutation\b/ } else { $v{$k} = undef } }   # -F query=@FILE: the query in FILE; another -F key=@file is read when it runs
          elsif ($k eq 'query') { $q = $f->[1] ? $fill->($x) : $x } else { $v{$k} = $f->[1] ? $fill->($x) : $x }
        }
        $deny = graphql_local_deny($q, \%v) if defined $q && $known && !$mut;
      }
    }
    elsif ($get) { $state = defined $ep ? api_state($epq // $epn) : 1 }
    else { $mut = 1 }
  } elsif ($GH_MUT{$s} && $s2 =~ $GH_MUT{$s}) { $mut = 1 }
  elsif (!($s eq 'repo' && $s2 eq 'clone') && $s !~ /^(?:extension|ext|gist)$/) { $state = 1 }
  my $top = $repo_flag ? '' : ' @ ' . (git_top($ctx->{cwd}) // $ctx->{cwd});
  my @sw = do { my (@x, @s) = (@lead, @w); while (@x) { my $o = shift @x; if ($o =~ /\A(?:-R|--repo)\z/) { shift @x; next } push @s, $o unless $o =~ /\A(?:-R|--repo=)./ } @s };   # the words without the repo that -R or --repo names
  @sw = grep { !m{\A[\w.-]+/[\w.-]+\z} } @sw if $s eq 'repo';   # nor the OWNER/REPO of gh repo
  my $sec = may_print_secret(@sw) || ($s eq 'auth' && $s2 eq 'status' && grep { /\A-[A-Za-z]*t[A-Za-z]*\z/ } @w) ? 1 : 0;   # gh auth status -t prints the token
  add_item($ctx, {kind => 'gh', key => 'gh ' . join(' ', @lead, @w) . $top, summary => head('gh ' . join(' ', @lead, @w)), local_deny => $deny, save => 1, state => $state, mutation => $mut, secret => $sec});
}

# ---------- batch modes (classify only; nothing is executed) ----------
sub batch_classify {
  binmode STDOUT;
  while (my $l = <STDIN>) {
    my $r = eval { $J->decode($l) } or next;
    my $t0 = Time::HiRes::time();
    my $c = eval { classify_call($r->{name} // '', $r->{input} || {}, $r->{cwd} // '') } || {err => "$@"};
    my $us = int((Time::HiRes::time() - $t0) * 1e6);
    print $J->encode({idx => $r->{idx}, us => $us, err => $c->{err},
      items => [map { {kind => $_->{kind}, summary => redact($_->{summary}), key => sha1_hex($_->{key} // ''), local_deny => (ref $_->{local_deny} ? ($_->{local_deny}{hard} ? 1 : 2) : $_->{local_deny} ? 1 : 0), nodedupe => ($_->{nodedupe} ? 1 : 0), state => ($_->{state} ? 1 : 0), save => ($_->{save} ? 1 : 0), mutation => ($_->{mutation} ? 1 : 0), secret => ($_->{secret} ? 1 : 0)} } @{$c->{items} || []}],
      possible => [map { {kind => $_->{kind}, summary => redact($_->{summary})} } @{$c->{possible} || []}]}), "\n";
  }
}
sub batch_replay {
  binmode STDOUT; $REPLAY = 1;
  if ($O{clone_birth}) { my $b = read_json($O{clone_birth}) || {}; %BIRTH = %$b }
  if ($O{presence}) { my $p = read_json($O{presence}) || {}; %PRES = %$p }
  if ($O{probe_lib}) { my $ok = do $O{probe_lib}; die "probe lib $O{probe_lib}: " . ($@ || $!) . "\n" unless $ok }   # answers the clone checks of the new rule 1 reads as the clone was at each call's time
  while (my $l = <STDIN>) {
    my $r = eval { $J->decode($l) } or next;
    $NOW = $r->{epoch}; @LOGX = ();
    $IN = {session_id => $r->{session_id}, agent_id => $r->{agent_id}, agent_type => $r->{agent_type}, prompt_id => $r->{prompt_id}, tool_use_id => $r->{id},
           cwd => $r->{cwd}, tool_name => $r->{name}, tool_input => $r->{input} || {}, transcript_path => $r->{transcript_path}, hook_event_name => 'PreToolUse'};
    $MODE = 'pre';
    my $res = eval { pre($IN) }; my $err = $@;
    my $dec = $err ? 'error' : !$res ? 'allow' : defined $res->{deny} ? 'deny' : 'allow-recorded';
    if (!$err && $res && defined $res->{context} && ($res->{why} // '') =~ /#/) {
      my $pf = "$O{state}/pending/" . safe($r->{id});
      if (-e $pf) { $MODE = $r->{post_failed} ? 'postfail' : 'post'; eval { ledger_post({%$IN, tool_response => {stdout => ($r->{post_failed} ? '' : 'replayed output'), stderr => ($r->{post_failed} ? 'replayed failure' : '')}}, $pf) } }
    }
    print $J->encode({idx => $r->{idx}, decision => $dec, why => ($res ? $res->{why} : undef), err => ($err ? substr($err, 0, 200) : undef), reason => ($res && defined $res->{deny} ? substr($res->{deny}, 0, 700) : undef)}), "\n";
  }
}
1;
