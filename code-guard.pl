#!/usr/bin/perl
# code-guard launcher. Claude Code runs this for every hook event listed in settings.snippet.json.
# It decides scope with no modules beyond core Perl, then loads code-guard-main.pl from the same folder.
#  - Outside the root folder (hook input "cwd" and $CLAUDE_PROJECT_DIR both outside): exit 0, nothing else runs.
#  - Inside: run the main logic. If the main file is missing or fails to compile, a PreToolUse call is
#    DENIED (fail closed); Stop/SubagentStop/UserPromptSubmit/PostToolUse let the action through and log.
#  - It never exits 2, which Stop would treat as "keep working": the END block turns a 2 into a 1.
# Usage: code-guard.pl <pre|post|postfail|prompt|stop|substop|classify|replay> [--root DIR] [--state DIR] [...]
BEGIN {   # a hook inherits the user's environment: PERL5LIB and PERLLIB can put other builds of core modules first, and PERL5OPT (-C), PERL_UNICODE and PERLIO change how the input is read. Run again without them, before any module loads
  my @v = grep { defined $ENV{$_} } qw(PERL5LIB PERLLIB PERL5OPT PERL_UNICODE PERLIO);
  if (@v) { delete @ENV{@v}; exec { $^X } $^X, $0, @ARGV; binmode STDIN; binmode STDOUT; binmode STDERR }   # only if the exec fails: at least read and write bytes
}
use strict; use warnings;
use feature 'fc';
END { $? = 1 if $? == 2 }
my $mode = shift @ARGV // '';
my %opt = (root => ($ENV{HOME} // '') . '/Code', state => ($ENV{HOME} // '') . '/.claude/code-guard/state');
while (@ARGV) { my $k = shift @ARGV; if ($k =~ /^--([\w-]+)$/) { (my $n = $1) =~ tr/-/_/; $opt{$n} = shift @ARGV; } else { push @{$opt{'?'}}, $k } }   # a word that is no --name (--name=value, a stray word) is kept for the main file to report
my $batch = ($mode eq 'classify' || $mode eq 'replay');
my $raw = $batch ? '' : do { local $/; <STDIN> } // '';
# The root check runs before the main file loads, so it carries a copy of the main file's OS switch and path key, kept the same word for word (the self-test compares them) (F5)
our $OSNAME;   # undef: the system is $^O. A test sets it to force another system, and managed_key for the one path key it makes; nothing else does
sub cg_os {   # 'darwin', 'linux' or 'windows', worked out on every call: msys (the perl of Git Bash), cygwin and MSWin32 are windows; any other system but darwin counts as linux (POSIX tools, and names that differ only in case are different files)
  my $o = $OSNAME // $^O;
  return 'windows' if $o eq 'msys' || $o eq 'cygwin' || $o eq 'MSWin32';
  return $o eq 'darwin' ? 'darwin' : 'linux';
}
sub cg_path_key {   # the form in which two paths are compared: only for comparing, never a path to open or run; undef for no path (undef, '' or a reference), so check it before comparing. Lexical: nothing is looked up and no link is followed, so it comes after real_path, not instead of it. Repeated and trailing separators go (/ and d:/ keep theirs), . and .. resolve (.. stops at the root), and a relative path stays relative ('.' when nothing is left). Case folds on darwin and windows (APFS and NTFS ignore it), never on linux. On windows only, \ separates too, and D:\x, D:/x, d:/x, /d/x (Git Bash), /cygdrive/d/x (Cygwin), \\?\D:\x, \\.\D:\x and \??\D:\x (the NT form in which a junction's target is read, GA-2) all give d:/x, D:x (relative to drive D's own folder) gives d:x, and \\server\share\x gives //server/share/x, with .. kept below the share; a name's ::$DATA (its default data stream, which is the file itself) goes (GA-3); \x, rooted on the current drive, which no lexical key knows, gives \x, apart from /x and from every drive (GA-1). On darwin and linux \ is part of a name and D: is a name like any other. Self-contained (no options, no other helper), so the launcher can carry a copy
  my $p = shift; return undef unless defined $p && !ref $p && length $p;
  my $os = cg_os(); my ($pre, $unc, $root, $cur) = ('', 0, 0, 0);   # $pre: the drive (d:); $unc: the path starts at \\server\share; $cur: at \x, the root of the current drive
  if ($os eq 'windows') {
    $cur = 1 if $p =~ m{\A\\(?![\\/])};   # one \ and a name: the root of the current drive (GA-1)
    $p =~ tr{\\}{/};
    $cur = 0 if $p =~ s{\A(?://[?.]|/\?\?)/unc/}{//}i or $p =~ s{\A(?://[?.]|/\?\?)/(?=[A-Za-z]:)}{};   # \\?\, \\.\ and \??\ (GA-2) before a drive or UNC\ name the same file
    $p =~ s{::\$data(?=/|\z)}{}gi;   # NAME::$DATA, the default data stream, is the file NAME (GA-3)
    if ($cur) { $root = 1 }
    elsif ($p =~ s{\A([A-Za-z]):}{}) { $pre = "$1:" }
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
  $k = $cur ? "\\$k" : $unc ? "//$k" : $root ? "$pre/$k" : length($pre . $k) ? $pre . $k : '.';
  return $os eq 'linux' ? $k : fc($k);
}
sub under {   # 1 when the path is the root or under it, compared by cg_path_key as the main file compares paths (case folds on macOS and Windows, and on Windows D:\x, D:/x and /d/x are one path), with macOS's /System/Volumes/Data firmlink taken off; a path that only starts with the root's name, or leaves it by .., is not under it (F5). On windows a short (8.3) name on either side, which is not looked up, may stand for the name on the other, so a path that may be under the root counts as under it and the guard runs (GA-3)
  my ($p, $r) = @_; my ($kp, $kr) = (cg_path_key($p), cg_path_key($r)); return 0 unless defined $kp && defined $kr;
  s{^/system/volumes/data(?=/|$)}{}i for $kp, $kr; $kr =~ s{/\z}{};   # a root keeps its / (/ and d:/): without it, "$kr/" starts what is under it
  return 1 if $kp eq $kr || index($kp, "$kr/") == 0;
  return 0 unless cg_os() eq 'windows' && length $kr;
  my $s = '[^/.~]{1,6}~[0-9]{1,6}(?:\.[^/.~]{1,3})?';   # a short name in a folded key, as the main file's $CG_SHORT
  my @a = split m{/}, $kp, -1; my @b = split m{/}, $kr, -1; return 0 if @a < @b;
  for my $i (0 .. $#b) { next if $a[$i] eq $b[$i] || ($i && length $a[$i] && length $b[$i] && ($a[$i] =~ /\A$s\z/ || $b[$i] =~ /\A$s\z/)); return 0 }   # the drive is never a short name
  return 1;
}
sub on_disk {   # 1 when the folder, or a folder above it, is the root's own folder on disk (the same device and inode): install.sh writes the root resolved, and Claude Code sends the cwd as the session opened it, so a cwd reached through a link, a junction or a subst drive is still under the root. A link met on the way is followed to its target, since the folders above a link to a folder in the root are not the root's. A link in the way that does not resolve counts as under it (fail closed). Each folder is named by its key, so .. is applied first. Asked only when no key matches: one stat per folder, and one readlink per link (GW8-1)
  my ($p, $r) = @_; my $k = cg_path_key($p); return 0 unless defined $k && $k =~ m{\A(?:[a-z]:)?/}i && defined $r && length $r;
  my @rs = stat $r; return 0 unless @rs && $rs[1];   # no root on disk, or a perl that gives no inode numbers: nothing to compare
  my $hops = 0;
  while (1) {
    my @s = stat $k; return 1 if @s ? ($s[0] == $rs[0] && $s[1] == $rs[1]) : -l $k;
    if (-l $k && $hops++ < 40) {   # a link (a junction on windows): go on from its target
      my $t = readlink $k;
      $t = ($k =~ s{/[^/]+\z}{}r) . "/$t" if defined $t && length $t && $t !~ m{\A(?:[A-Za-z]:)?[\\/]};   # a relative target is read from the link's folder
      my $tk = cg_path_key($t);
      if (defined $tk && $tk =~ m{\A(?:[a-z]:)?/}i && $tk ne $k) { $k = $tk; next }
    }
    (my $up = $k) =~ s{/[^/]+\z}{}; $up .= '/' if $up =~ m{\A(?:[a-z]:)?\z}i; last if $up eq $k; $k = $up;
  }
  return 0;
}
unless ($batch) {
  my $i = index($raw, '"tool_input"'); my $top = $i >= 0 ? substr($raw, 0, $i) : $raw;   # the top-level "cwd" comes before tool_input; a "cwd" inside tool_input is not read
  my ($cwd) = $top =~ /"cwd"\s*:\s*"((?:[^"\\]|\\.)*)"/;
  if (defined $cwd) { $cwd =~ s/\\(["\\\/])/$1/g; }
  elsif (index($raw, '"cwd"') >= 0) { require JSON::PP; my $j = eval { JSON::PP->new->utf8->decode($raw) }; $cwd = $j->{cwd} if ref $j eq 'HASH' && defined $j->{cwd} && !ref $j->{cwd}; }   # cwd after tool_input: decode (E2)
  exit 0 unless under($cwd, $opt{root}) || under($ENV{CLAUDE_PROJECT_DIR}, $opt{root}) || on_disk($cwd, $opt{root}) || on_disk($ENV{CLAUDE_PROJECT_DIR}, $opt{root});   # by key, then on disk (GW8-1)
}
if ($mode eq 'post' || $mode eq 'postfail') {   # fast path: only calls that pre recorded, and Workflow launches, need work
  my $i = rindex($raw, '"tool_use_id"'); my $tuid = ($i >= 0 && substr($raw, $i, 300) =~ /^"tool_use_id"\s*:\s*"([^"]+)"/) ? $1 : '';
  (my $safe = $tuid) =~ s/[^\w.-]/_/g; $safe = substr($safe, 0, 120);
  exit 0 unless (length $safe && -e "$opt{state}/pending/$safe") || $raw =~ /"tool_name"\s*:\s*"Workflow"/;
}
sub jstr { my $s = shift; $s =~ s/(["\\])/\\$1/g; $s =~ s/\n/\\n/g; $s =~ s/([\x00-\x1f])/sprintf('\\u%04x', ord $1)/ge; return "\"$s\""; }
my $dir = $0 =~ m{/} ? ($0 =~ s{/[^/]*$}{}r) : '.';
$opt{guard_dir} //= $dir;
my $main = "$dir/code-guard-main.pl";
my $ok = eval { my $r = do $main; die($@ || "cannot load $main: $!\n") unless defined $r; CodeGuard::run($mode, $raw, \%opt); 1; };
exit 0 if $ok;
my $err = $@ // 'unknown error'; $err =~ s/\s+$//; $err = substr($err, 0, 2000);
$err = eval { CodeGuard::redact($err) } // '(error text withheld)' if defined &CodeGuard::redact;
$err = substr($err, 0, 400);
eval { my $ld = "$opt{state}/log"; mkdir $opt{state}; mkdir $ld; open my $fh, '>>', "$ld/errors.log" or die; print $fh scalar(gmtime) . " mode=$mode error=$err\n"; close $fh; };
if ($mode eq 'pre') {
  my $ev = $raw =~ /"hook_event_name"\s*:\s*"PreSkillShellCommand"/ ? 'PreSkillShellCommand' : 'PreToolUse';
  my $why = jstr("code-guard: internal error, so this call is blocked (fail closed): $err. The guard files are in $dir; see INSTALL.md there to fix or uninstall.");
  print '{"hookSpecificOutput":{"hookEventName":"' . $ev . '","permissionDecision":"deny","permissionDecisionReason":' . $why . '}'
    . ($ev eq 'PreSkillShellCommand' ? ',"decision":"block","reason":' . $why : '') . '}';
}
exit 0;
