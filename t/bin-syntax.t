use strictures 2;

use File::Copy qw(copy);
use File::Path qw(make_path);
use File::Spec;
use File::Temp qw(tempdir);
use FindBin;
use Test2::V0;

my @scripts = ('bin/overnet-irc-server');

for my $script (@scripts) {
  my $path = File::Spec->catfile($FindBin::Bin, '..', split m{/}mx, $script);
  my $ok   = system($^X, '-c', $path) == 0;
  ok $ok, "$script compiles";
}

# An installed launcher must not give nearby checkout libraries precedence.
my $tmp = tempdir(CLEANUP => 1);
my $bin = "$tmp/prefix/bin";
make_path($bin);
copy("$FindBin::Bin/../bin/overnet-irc-server", "$bin/overnet-irc-server") or die $!;
for my $lib ("$tmp/prefix/lib", "$tmp/core-perl/lib") {
  my $dir = "$lib/Overnet/Program/IRC/Script";
  make_path($dir);
  open my $fh, '>', "$dir/Main.pm" or die $!;
  print {$fh} "package Overnet::Program::IRC::Script::Main; sub run { 42 } 1;\n";
  close $fh or die $!;
}
my $status = system($^X, "$bin/overnet-irc-server", '--help');
is $status, 0, 'launcher uses its configured Perl libraries, not adjacent trees';

done_testing;
