use strictures 2;
use Test2::V0;
use Digest::SHA qw(sha256_hex);
use File::Temp qw(tempdir);
use FindBin;
use IPC::Open3 qw(open3);
use IO::Select;
use IO::Socket::INET;
use MIME::Base64 qw(decode_base64 encode_base64);
use Overnet::Core::Nostr;
use Overnet::Authority::Delegation;
use IO::Socket::SSL qw(SSL_VERIFY_PEER);
use IO::Socket::SSL::Utils qw(CERT_create CERT_free KEY_free PEM_cert2file PEM_key2file);
use JSON ();
use POSIX qw(WNOHANG);
use Symbol qw(gensym);
use Time::HiRes qw(time sleep);

plan skip_all => 'private opt-in service proof' if !$ENV{OVERNET_TEST_IRC_NAMES_WORKER};
$SIG{ALRM} = sub { die "installed relay handoff fixture exceeded its overall deadline" };
alarm 110;

my $root = tempdir(CLEANUP => 1, ($ENV{OVERNET_QUADLET_WORKDIR} ? (DIR => $ENV{OVERNET_QUADLET_WORKDIR}) : ()));
my $worker_root = "$root/worker";
my $state_root = "$root/state";
my $tls_root = "$root/tls";
my $relay_root = "$root/relay";
mkdir $_ or die "create fixture subdirectory" for ($worker_root, $state_root, $tls_root, $relay_root);
my $desired = "$worker_root/desired";
my $health = "$state_root/health";
my $receipt = "$state_root/worker-status";
my $quadlet = $ENV{OVERNET_TEST_IRC_QUADLET};
my $port_override;
my $container_identity;
my $program = $ENV{OVERNET_TEST_IRC_SERVICE_BIN} || "$FindBin::Bin/../bin/overnet-irc-server";
my $pid;
my @children;
END {
  local $?;
  eval { quadlet_action('cleanup'); 1 } if $quadlet;
  for my $pid (reverse @children) {
    kill 'TERM', $pid;
    for (1 .. 100) {
      last if waitpid($pid, WNOHANG) != 0;
      sleep 0.03;
    }
    if (waitpid($pid, WNOHANG) == 0) {
      kill 'KILL', $pid;
      waitpid($pid, 0);
    }
  }
}

sub release {
  my ($mode, %args) = @_;
  die "unknown fixture mode" if $mode !~ /\A(?:rotate|descending|badrestore|dies|reference)\z/mxs;
  my $source = <<"MODE" . <<'WORKER';
my \$mode = '$mode';
MODE
use strictures 2;
use Time::HiRes qw(CLOCK_MONOTONIC clock_gettime);
use Overnet::Program::LiveHandoff::WorkerIPC;
my ($generation) = @ARGV;
my $wire = Overnet::Program::LiveHandoff::WorkerIPC->new(
  reader => \*STDIN, writer => \*STDOUT, generation => $generation,
);
while (1) {
  my $deadline = clock_gettime(CLOCK_MONOTONIC) + 30;
  my $request = eval { $wire->_receive($deadline) } or exit 0;
  exit 2 if $request->{generation} ne $generation;
  my ($op, $arg) = @{$request}{qw(operation body)};
  my $reply;
  if ($op eq 'ready') {
    $reply = 'ready';
  } elsif ($op eq 'snapshot') {
    $reply = 'names-v1';
  } elsif ($op eq 'restore') {
    exit 3 if $mode eq 'badrestore' || $arg ne 'names-v1';
    $reply = 'stored';
  } elsif ($op eq 'dispatch') {
    exit 4 if ref $arg ne 'HASH' || keys %{$arg} != 2
      || $arg->{kind} ne 'order-irc-names' || ref $arg->{names} ne 'ARRAY';
    exit 0 if $mode eq 'dies';
    my @names = sort @{$arg->{names}};
    $reply = $mode eq 'descending' ? [reverse @names] : [@names[1 .. $#names], $names[0]];
  }
  $wire->_send({%{$request}, body => $reply}, $deadline);
}
WORKER
  if ($mode eq 'reference') {
    open my $reference, '<:raw', "$FindBin::Bin/../deploy/podman/names-worker.pl" or die "read packaged reference artifact";
    my $size = sysread($reference, $source, 32_769);
    die "invalid packaged reference size" if !defined $size || !$size || $size > 32_768;
    close $reference or die "close packaged reference artifact";
  }
  my $digest = sha256_hex($source);
  if ($args{operator}) {
    my $input = "$root/operator-artifact";
    open my $artifact, '>:raw', $input or die "write operator fixture";
    print {$artifact} $source, ($args{damaged} ? "\n# damaged\n" : q{}) or die "write operator fixture";
    close $artifact or die "close operator fixture";
    my $errors = gensym;
    my $operator = open3(my $in, my $out, $errors, "$FindBin::Bin/../deploy/podman/install.sh",
      '--stage-worker', $input, $digest);
    close $in;
    my $io = IO::Select->new($out, $errors);
    my $until = time() + 20;
    my $output = q{};
    while ($io->count && time() < $until && length($output) <= 1024) {
      for my $handle ($io->can_read(0.05)) {
        my $count = sysread($handle, my $chunk, 512);
        if (!$count) {
          $io->remove($handle);
          next;
        }
        $output .= $chunk;
      }
    }
    if ($io->count) {
      kill 'TERM', $operator;
      waitpid($operator, 0);
      die "operator receipt observation exceeded fixture budget";
    }
    waitpid($operator, 0);
    my $exit = $? >> 8;
    diag("operator exit=$exit: $output") if $quadlet;
    return [$exit, $output, $digest];
  }
  my $artifact = "$worker_root/$digest.pl";
  open my $script, '>', "$worker_root/pending-worker" or die "write fixture release";
  print {$script} $source, ($args{damaged} ? "\n# bad digest\n" : q{}) or die "write fixture release";
  close $script or die "close fixture release";
  chmod 0400, "$worker_root/pending-worker" or die "protect fixture release";
  rename "$worker_root/pending-worker", $artifact or die "stage fixture worker";
  open my $selector, '>', "$worker_root/pending" or die "write fixture selector";
  my $historical_request = 'a' x 32;
  print {$selector} "$digest $historical_request\n" or die "write fixture selector";
  close $selector or die "close fixture selector";
  rename "$worker_root/pending", $desired or die "select fixture worker";
  open my $previous, '>', $receipt or die "write previous receipt";
  print {$previous} "$historical_request $digest committed promoted\n" or die "write previous receipt";
  close $previous or die "close previous receipt";
}

sub send_line {
  my ($socket, $line) = @_;
  my $wire = "$line\r\n";
  my $size = $socket->syswrite($wire);
  die "short fixture TLS write" if !defined $size || $size != length $wire;
  return;
}

sub read_line {
  my ($socket, $until) = @_;
  my $line = q{};
  while (time() < $until && length $line < 1024) {
    next if !$socket->pending && !IO::Select->new($socket)->can_read(0.05);
    my $n = $socket->sysread(my $byte, 1);
    next if !defined($n) && $socket->want_read;
    die "fixture TLS closed" if !$n;
    return $line if $byte eq "\n";
    $line .= $byte;
  }
  die "fixture TLS line deadline";
}

sub read_until {
  my ($socket, $pattern) = @_;
  my $until = time() + 4;
  my @lines;
  while (time() < $until && @lines < 40) {
    my $line = read_line($socket, $until);
    push @lines, $line;
    return \@lines if $line =~ $pattern;
  }
  die "fixture did not see expected IRC line";
}

sub names {
  my ($sock) = @_;
  send_line($sock, 'NAMES #room');
  return join "\n", grep { /\A:\S+[ ](?:353|366)[ ]/mxs } @{read_until($sock, qr/\b366\b/)};
}

sub quadlet_action {
  my ($action, @args) = @_;
  open my $command, '-|', 'bash', $quadlet, $action, $root, @args
    or die "launch private Quadlet helper for $action";
  my $response = q{};
  while (length($response) <= 4096) {
    my $count = sysread($command, my $chunk, 4097 - length($response));
    die "Quadlet helper output read failed" if !defined $count;
    last if !$count;
    $response .= $chunk;
  }
  close $command or die "Quadlet helper failed: $action";
  die "Quadlet helper output exceeded test budget" if length($response) > 4096;
  return $response;
}

sub reserve_port {
  my $reserve = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1)
    or die "reserve fixture loopback port";
  my $port = $reserve->sockport;
  close $reserve or die "release fixture port";
  return $port;
}

sub start_authority_relay {
  my ($relay_script, $users) = @_;
  require Net::Nostr::Client;
  require Net::Nostr::Group;
  my $port = reserve_port();
  my $dial_url = "ws://127.0.0.1:$port";
  my $url = $dial_url;
  my $snapshot_key = Overnet::Core::Nostr->generate_key;
  my ($relay, $input, $output, $errors);
  if ($quadlet) {
    $url = quadlet_action('start-relay', $port, $snapshot_key->pubkey_hex);
    chomp $url;
    die "invalid generated test relay URL" if $url !~ /\Aws:\/\/overnet-handoff-[a-z0-9-]+-relay:7448\z/mxs;
  } else {
    $errors = gensym;
    $relay = open3($input, $output, $errors, $^X, $relay_script,
      '--host', '127.0.0.1', '--port', $port, '--relay-url', $url,
      '--snapshot-pubkey', $snapshot_key->pubkey_hex, '--store-file', "$relay_root/relay-store.json");
    push @children, $relay;
    close $input;
  }
  my $ready;
  for (1 .. 100) {
    $ready = eval {
      my $probe = Net::Nostr::Client->new;
      $probe->connect($dial_url);
      $probe->disconnect;
      1;
    };
    last if $ready;
    sleep 0.03;
  }
  if (!$ready) {
    my $diag = q{};
    sysread($errors, $diag, 1024) if $errors && IO::Select->new($errors)->can_read(0);
    die "actual authority relay unavailable: $diag";
  }
  my $now = int(time()) - 10;
  my @members = map { $users->{$_}->pubkey_hex } qw(alice bob carol);
  my @seed = (
    Net::Nostr::Group->metadata(pubkey => $snapshot_key->pubkey_hex, group_id => 'room', created_at => $now, closed => 1),
    Net::Nostr::Group->admins(pubkey => $snapshot_key->pubkey_hex, group_id => 'room', created_at => $now + 1,
      members => [{pubkey => $members[0], roles => ['irc.operator']}]),
    Net::Nostr::Group->members(pubkey => $snapshot_key->pubkey_hex, group_id => 'room', created_at => $now + 2, members => \@members),
  );
  for my $item (@seed) {
    my $plain = $item->to_hash;
    my $event = $snapshot_key->create_event_hash(map { $_ => $plain->{$_} } qw(kind created_at tags content));
    my $published = Overnet::Core::Nostr->publish_event(relay_url => $dial_url, event => $event, timeout_ms => 1000);
    ok($published->{accepted}, 'actual loopback authority relay accepts signed enrollment snapshot');
  }
  return {url => $url, pid => $relay, output => $output, errors => $errors, snapshot => $snapshot_key->pubkey_hex};
}

sub register_with_sasl {
  my ($socket, $nick, $key, $url) = @_;
  send_line($socket, 'CAP LS 302');
  read_until($socket, qr/\bLS\b[^\r]*\bsasl\b/);
  send_line($socket, 'CAP REQ :sasl');
  read_until($socket, qr/\bACK\s+:sasl/);
  send_line($socket, "NICK $nick");
  send_line($socket, "USER $nick 0 * :$nick");
  send_line($socket, 'AUTHENTICATE NOSTR');
  my $until = time() + 5;
  my $payload = q{};
  for (1 .. 10) {
    my $line = read_line($socket, $until);
    next if $line !~ /\AAUTHENTICATE ([A-Za-z0-9+\/=]+)\r\z/;
    my $chunk = $1;
    $payload .= $chunk if $chunk ne '+';
    last if length($chunk) < 400;
  }
  my $challenge = JSON::decode_json(decode_base64($payload));
  is($challenge->{relay_url}, $url, "$nick SASL challenge binds the exact local relay");
  my $auth = Overnet::Authority::Delegation->create_auth_event(
    key => $key, challenge => $challenge->{challenge}, scope => $challenge->{scope},
  );
  my $grant = Overnet::Authority::Delegation->create_delegation_grant_event(
    key => $key, relay_url => $url, scope => $challenge->{scope}, delegate_pubkey => $challenge->{delegate_pubkey},
    session_id => $challenge->{session_id}, expires_at => $challenge->{expires_at}, kind => $challenge->{grant_kind}, nick => $nick,
  );
  my $wire = encode_base64(JSON::encode_json({auth_event => $auth, delegate_event => $grant}), q{});
  my @chunks = $wire =~ /.{1,400}/g;
  push @chunks, '+' if length($chunks[-1]) == 400;
  send_line($socket, "AUTHENTICATE $_") for @chunks;
  my $sasl = join q{}, @{read_until($socket, qr/\b90[34]\b/)};
  like($sasl, qr/\b903\b/, "$nick authenticates via actual relay delegation");
  die "actual IRC SASL rejected fixture grant" if $sasl !~ /\b903\b/;
  send_line($socket, 'CAP END');
  my $registered = join q{}, @{read_until($socket, qr/\b376\b|\b422\b/)};
  like($registered, qr/\b001\b/, "$nick registers only after real TLS SASL");
  return $grant->{id};
}

my ($ca, $ca_key) = CERT_create(CA => 1, subject => {commonName => 'loopback-only'});
my ($cert, $server_key) = CERT_create(issuer => [$ca, $ca_key], purpose => 'server',
  subject => {commonName => 'localhost'}, subjectAltNames => [['DNS', 'localhost']]);
PEM_cert2file($ca, "$tls_root/ca.pem") or die "write fixture CA";
PEM_cert2file($cert, "$tls_root/cert.pem") or die "write fixture certificate";
PEM_key2file($server_key, "$tls_root/key.pem") or die "write fixture key";
CERT_free($_) for ($ca, $cert);
KEY_free($_) for ($ca_key, $server_key);
release('descending');
my %keys = map { $_ => Overnet::Core::Nostr->generate_key } qw(alice bob carol);
my $relay = $quadlet || $ENV{OVERNET_TEST_IRC_RELAY_SCRIPT}
  ? start_authority_relay($ENV{OVERNET_TEST_IRC_RELAY_SCRIPT}, \%keys) : undef;
my %grants;
{
  local $ENV{OVERNET_EXPERIMENT_IRC_WORKER_SELECTOR} = $desired;
  local $ENV{OVERNET_EXPERIMENT_IRC_WORKER_RELEASES} = $worker_root;
  local $ENV{OVERNET_EXPERIMENT_IRC_WORKER_STATUS} = $receipt;
  my ($in, $out, $errors);
  if ($quadlet) {
    $port_override = reserve_port();
    quadlet_action('start-irc', $port_override, $relay->{snapshot});
    $container_identity = quadlet_action('identity');
    like($container_identity, qr/\A(?:[0-9a-f]{64} [1-9][0-9]* true\n){2}\z/, 'two actual active rootless container identities');
  } else {
    $errors = gensym;
  $pid = open3($in, $out, $errors, $^X, $program, 'service',
    '--listen-host', '127.0.0.1', '--listen-port', '0',
    '--health-file', $health, '--signing-key-file', "$state_root/signing.pem",
    '--tls', '--tls-cert-chain-file', "$tls_root/cert.pem", '--tls-private-key-file', "$tls_root/key.pem",
    ($relay ? ('--group-host', 'groups.example.test', '--channel-group', '#room=room',
      '--snapshot-pubkey', $relay->{snapshot}, '--authority-relay-url', $relay->{url},
      '--authority-relay-poll-interval-ms', 50, '--authority-relay-query-timeout-ms', 1000) : ()));
  push @children, $pid;
  }
  my $details;
  for (1 .. 160) {
    if (open my $fh, '<', $health) {
      my $data = do { local $/; <$fh> };
      close $fh;
      $details = eval { JSON::decode_json($data)->{details} };
      last if $details && $details->{listen_port};
    }
    sleep 0.03;
  }
  if (!$details || !$details->{listen_port}) {
    my $readable = $errors && IO::Select->new($errors)->can_read(0);
    my $diagnostic = q{};
    sysread($errors, $diagnostic, 4096) if $readable;
    die "actual IRC service did not become ready: $diagnostic";
  }
  my @clients;
  for my $nick (qw(alice bob carol)) {
    my $socket = IO::Socket::SSL->new(PeerAddr => '127.0.0.1', PeerPort => ($port_override || $details->{listen_port}),
      SSL_ca_file => "$tls_root/ca.pem", SSL_verify_mode => SSL_VERIFY_PEER,
      SSL_verifycn_name => 'localhost', SSL_verifycn_scheme => 'http', Timeout => 3)
      or die "actual service TLS connection failed: $IO::Socket::SSL::SSL_ERROR";
    if ($relay) {
      $grants{$nick} = register_with_sasl($socket, $nick, $keys{$nick}, $relay->{url});
    } else {
      send_line($socket, "NICK $nick");
      send_line($socket, "USER $nick 0 * :$nick");
      read_until($socket, qr/\b376\b|\b422\b/);
    }
    send_line($socket, 'JOIN #room');
    read_until($socket, qr/\b366\b/);
    push @clients, $socket;
  }
  my ($alice, $bob) = @clients;
  my @connections = map { [fileno($_), $_->sockport, $_->peerport, $_->get_fingerprint] } @clients;
  my $built_in = names($alice);
  like($built_in, qr/\b353\b[^\n]*:[@+]?alice bob carol\r/, 'ordinary NAMES output exists before the first worker');
  unlike($built_in, qr/\b353\b[^\n]*:carol bob [@+]?alice\r/, 'historical selection is not used at cold start');
  my $reference = release('reference', operator => 1);
  is($reference->[0], 0, 'fresh request commits packaged reference artifact');
  is(names($alice), $built_in, 'reference artifact preserves the complete built-in NAMES reply');
  my $initial = release('descending', operator => 1);
  is($initial->[0], 0, 'first post-start operator request activates the optional worker');
  like(names($alice), qr/\b353\b[^\n]*:carol bob [@+]?alice\r/, 'initial artifact orders the real IRC NAMES response');
  my $damaged = release('rotate', damaged => 1, operator => 1);
  is($damaged->[0], 65, 'installer rejects damaged artifact before selecting it');
  like($damaged->[1], qr/selector was not changed/, 'operator can distinguish local digest rejection');

  sleep 0.65;
  like(names($alice), qr/\b353\b[^\n]*:carol bob [@+]?alice\r/, 'bad digest leaves the initial worker active');
  my $failed = release('badrestore', operator => 1);
  is($failed->[0], 65, 'installer receives a definitive rejected outcome');
  like($failed->[1], qr/Rejected \Q$failed->[2]\E \(request [0-9a-f]{32}\): candidate-failed/,
    'operator rejection names the exact expected digest and request');

  sleep 0.65;
  like(names($alice), qr/\b353\b[^\n]*:carol bob [@+]?alice\r/, 'restore failure leaves the initial worker active');
  send_line($alice, 'PRIVMSG #room :chat before healthy swap');
  my @after_abort = @{read_until($bob, qr/PRIVMSG #room :chat before healthy swap/)};
  send_line($bob, 'PING :after-abort-barrier');
  push @after_abort, @{read_until($bob, qr/PONG :after-abort-barrier/)};
  is(scalar(grep { /PRIVMSG #room :chat before healthy swap/ } @after_abort), 1,
    'one message arrives on the original TLS socket after rejecting the candidate');

  my $committed = release('rotate', operator => 1);
  is($committed->[0], 0, 'installer exits successfully only after actual promotion');
  like($committed->[1], qr/Committed \Q$committed->[2]\E \(request [0-9a-f]{32}\)/,
    'operator success identifies the requested digest');
  my ($committed_request) = $committed->[1] =~ /request ([0-9a-f]{32})/;
  open my $lookup, '-|', "$FindBin::Bin/../deploy/podman/install.sh",
    '--worker-status', $committed->[2], $committed_request or die "start read-only operator lookup";
  my $status = <$lookup>;
  ok(close $lookup, 'operator lookup exits successfully for the original request');
  is($status, $committed->[1], 'lookup returns the original decision without submitting a new request');
  my $repeat = release('rotate', operator => 1);
  is($repeat->[0], 0, 'installer can confirm an already-active release');
  isnt($repeat->[1], $committed->[1], 'same digest gets a fresh request rather than a stale prior receipt');
  my $ordered = q{};
  for (1 .. 20) {
    $ordered = names($alice);
    last if $ordered =~ /:bob carol [@+]?alice\r/;
    sleep 0.10;
  }
  like($ordered, qr/\b353\b[^\n]*:bob carol [@+]?alice\r/, 'new artifact changes real registered NAMES operation');
  if ($quadlet) {
    quadlet_action('freeze');
    my $started = Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC());
    my $timeout = release('descending', operator => 1);
    my $elapsed = Time::HiRes::clock_gettime(Time::HiRes::CLOCK_MONOTONIC()) - $started;
    ok($elapsed >= 14 && $elapsed <= 22, sprintf('no-receipt wait stays bounded (%.2fs)', $elapsed));
    is($timeout->[0], 75, 'paused stable container forces a real bounded no-receipt timeout');
    like($timeout->[1], qr/No matching receipt for \Q$timeout->[2]\E \(request [0-9a-f]{32}\); result unknown/,
      'timeout does not pretend to be rejection or success');
    my ($request) = $timeout->[1] =~ /request ([0-9a-f]{32})/;
    quadlet_action('thaw');
    my $resumed;
    for (1 .. 30) {
      if (open my $fh, '<', $receipt) {
        $resumed = <$fh>;
        close $fh;
        last if defined $resumed && $resumed =~ /\A\Q$request\E /;
      }
      sleep 0.1;
    }
    is($resumed, "$request $timeout->[2] rejected expired\n", 'expired selector is rejected without retracting it');
    like(names($alice), qr/\b353\b[^\n]*:bob carol [@+]?alice\r/, 'healthy worker still used after timeout resumes');
  }
  my $dies = release('dies', operator => 1);
  is($dies->[0], 0, 'candidate that is ready initially can commit');
  is(names($alice), $built_in, 'worker exit before settling NAMES preserves built-in output');
  sleep 0.65;
  is(names($alice), $built_in, 'no autonomous restart changes built-in output after failure');
  my $known_good = release('reference', operator => 1);
  is($known_good->[0], 0, 'packaged reference can recover the projection without a snapshot from the dead worker');
  is(names($alice), $built_in, 'reference recovery preserves default IRC ordering on the original connection');
  my $recovered = release('rotate', operator => 1);
  is($recovered->[0], 0, 'updated worker can restore the reference snapshot');
  like(names($alice), qr/\b353\b[^\n]*:bob carol [@+]?alice\r/,
    'original registered TLS connection sees recovered worker behavior');
  send_line($bob, 'PRIVMSG #room :chat after healthy swap');
  my @after_commit = @{read_until($alice, qr/PRIVMSG #room :chat after healthy swap/)};
  send_line($alice, 'PING :after-commit-barrier');
  push @after_commit, @{read_until($alice, qr/PONG :after-commit-barrier/)};
  is(scalar(grep { /PRIVMSG #room :chat after healthy swap/ } @after_commit), 1,
    'one reverse-direction message arrives on the original TLS socket after commit');
  if ($relay) {
    my $topic = 'installed handoff relay topic';
    send_line($alice, "TOPIC #room :$topic");
    my $seen = join q{}, @{read_until($bob, qr/TOPIC #room :\Q$topic\E/)};
    like($seen, qr/TOPIC #room :\Q$topic\E/, 'original Bob TLS connection receives delegated post-swap TOPIC');
    open my $store, '<:raw', "$relay_root/relay-store.json" or die "read actual fixture relay store";
    my $count = sysread($store, my $records, 131_073);
    close $store or die "close actual fixture relay store";
    die "fixture relay store exceeds observation budget" if !defined $count || $count > 131_072;
    my @topics = map {
      my $record = JSON::decode_json($_);
      ref($record) eq 'ARRAY' && $record->[0] eq '+' && ($record->[1]{kind} || 0) == 9002 ? ($record->[1]) : ()
    } grep {length} split /\n/mxs, $records;
    my @matching = grep {
      my %tag = map { $_->[0] => $_->[1] } @{$_->{tags}};
      ($tag{topic} || q{}) eq $topic && ($tag{overnet_actor} || q{}) eq $keys{alice}->pubkey_hex
        && ($tag{overnet_authority} || q{}) eq $grants{alice};
    } @topics;
    is(scalar @matching, 1, 'same real authority relay persisted TOPIC under the original signed grant');
    ok(kill(0, $relay->{pid}), 'initial independent authority relay process still runs') if !$quadlet;
  }
  is([map { [fileno($_), $_->sockport, $_->peerport, $_->get_fingerprint] } @clients], \@connections,
    'original TLS descriptors, connection ports, and verified certificate identities are unchanged');
  if ($quadlet) {
    my $after = quadlet_action('identity');
    is($after, $container_identity, 'original IRC and authority relay container IDs and PIDs are unchanged');
  } else {
    ok(kill(0, $pid), 'original IRC service process still runs');
  }
  $_->close(SSL_no_shutdown => 1) for @clients;
}
alarm 0;
done_testing;
