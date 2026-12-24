package main;

use strictures 2;

use Carp    qw(croak);
use Cwd     qw(abs_path);
use English qw(-no_match_vars);
use File::Spec;
use FindBin;
use IPC::Open3 qw(open3);
use Symbol     qw(gensym);
use Test2::V0;

my $deploy_dir   = abs_path(File::Spec->catdir($FindBin::Bin, File::Spec->updir, 'deploy', 'podman'));
my $install_test = File::Spec->catfile($deploy_dir, 'install-test.sh');

sub slurp {
    my ($path) = @_;
    open my $fh, '<', $path or croak "Can't read $path: $OS_ERROR";
    local $INPUT_RECORD_SEPARATOR = undef;
    return <$fh>;
}

sub run_install_test {
    my $stderr = gensym;
    my $pid    = open3(my $stdin, my $stdout, $stderr, 'bash', $install_test);
    close $stdin or croak "Can't close installer test input: $OS_ERROR";
    local $INPUT_RECORD_SEPARATOR = undef;
    my $output = (<$stdout> // q{}) . (<$stderr> // q{});
    waitpid $pid, 0;
    return ($CHILD_ERROR, $output);
}

subtest 'packaged services agree on their authority and network' => sub {
    my $stack       = File::Spec->catdir($deploy_dir, 'stack');
    my $irc         = slurp(File::Spec->catfile($stack, 'overnet-irc.container'));
    my $relay       = slurp(File::Spec->catfile($stack, 'overnet-authority-relay.container'));
    my ($irc_url)   = $irc   =~ /--authority-relay-url\s+(\S+)/smx;
    my ($relay_url) = $relay =~ /--relay-url\s+(\S+)/smx;
    is $irc_url,   'ws://overnet-authority-relay:7448', 'IRC uses the container network endpoint';
    is $relay_url, $irc_url,                            'delegations use the same relay URL on both services';
    like $relay, qr{^ContainerName=overnet-authority-relay$}smx, 'endpoint matches the container DNS name';

    for my $unit ($irc, $relay) {
        like $unit, qr{^Network=overnet\.network$}smx, 'service joins the packaged network';
        while ($unit =~ /^(?:Network|Volume)=([^:\n]+)/gsmx) {
            ok -f File::Spec->catfile($stack, $1), "reference $1 is included in the package";
        }
    }
    like $irc,     qr{^After=overnet-authority-relay\.service$}smx, 'boot orders the relay before IRC';
    like $irc,     qr{--group-host\s+\S+}smx,                       'hosted channel handling is enabled';
    like $irc,     qr{^PublishPort=127\.0\.0\.1:6667:6667$}smx,     'IRC is private by default';
    unlike $relay, qr{^PublishPort=}smx,                            'relay needs no host port';
};

subtest 'distribution includes both installer test scripts' => sub {
    my $manifest = slurp(File::Spec->catfile($FindBin::Bin, File::Spec->updir, 'MANIFEST'));
    for my $test ('install-test.sh', 'install-integration-test.sh') {
        like $manifest, qr{^deploy/podman/\Q$test\E(?:[^\S\n][^\n]*)?$}mx, "$test is listed in MANIFEST";
        ok -f File::Spec->catfile($deploy_dir, $test), "$test is present";
    }
};

subtest 'installer executes the deployment without operator edits' => sub {
    if ($EFFECTIVE_USER_ID == 0) {
        plan skip_all => 'rootless installer requires a non-root user';
    }
    my ($status, $output) = run_install_test();
    is $status, 0, 'installer regression checks succeed' or diag $output;
    like $output, qr{install-test:\s+PASS}smx, 'installer checks ran to completion';
};

done_testing;

1;
