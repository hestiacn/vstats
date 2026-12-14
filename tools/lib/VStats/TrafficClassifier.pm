package VStats::TrafficClassifier;
use v5.020;
use strict;
use warnings;
use JSON::PP ();
use Digest::SHA ();
use Socket qw(AF_INET AF_INET6 inet_pton);
use Time::Local qw(timegm);
use POSIX qw(floor);
use Encode qw(decode encode FB_CROAK LEAVE_SRC);
use VStats::OperatorEvidence;

# GPL version 2 or later. No file or network I/O here.
our $VERSION = '1.14';
my $ALGORITHM = 'vstats-traffic-v16';
my $word=qr/[^ \t]+/;
my $MAX_EPOCH = 4102444800;
my $PROVIDER = {provider_id=>'google_common',ua_tokens=>['Googlebot'],
    source_urls=>['https://developers.google.com/static/crawling/ipranges/common-crawlers.json'],parser_id=>'google_prefixes_v1'};
my $FIXED = {config_bytes=>1048576,snapshot_bytes=>2097152,attestation_bytes=>16384,evidence_bundle_bytes=>67108864,
    tokens=>128,token_bytes=>64,families=>64,paths=>2048,references=>2048,
    snapshots=>32,prefixes=>32768,json_depth=>32,max_window=>3600,distributed_max_window=>21600,rotation_max_window=>86400,max_gap=>604800,family_id_bytes=>32};
my $JSON = JSON::PP->new->canonical->allow_nonref;
my $DEFAULT = {
    schema_version => 1, hosts => [],
    crawler_tokens => [qw(Googlebot Bytespider bingbot AhrefsBot ClaudeBot GPTBot curl Wget python-requests fd-crm-enrich RisikomonitorNotify)],
    probe_families => [], site_references => [], exclude => [], behavior_include => [],
    scanner => {distinct_paths => 3, distinct_families => 2, window_seconds => 60},
    behavior => {enabled => 0, window_seconds => 60, min_requests => 60,
                distinct_user_agents => 4, distinct_platforms => 2,
                distinct_paths => 10, not_found_requests => 10},
    probing => {enabled => 0, window_seconds => 60, min_requests => 30,
                distinct_user_agents => 4, distinct_platforms => 2, paths => []},
    rapid_scan => {enabled => 0, window_seconds => 60, min_requests => 30,
                   distinct_paths => 20, not_found_requests => 10},
    distributed_login => {enabled => 0, window_seconds => 1800, min_requests => 30,
        min_sources => 3, min_post_requests => 10, distinct_user_agents => 8, distinct_platforms => 2,
        min_source_posts => 2, distinct_source_user_agents => 2, distinct_source_platforms => 2,
        shared_user_agents => 1, login_paths => [], admin_paths => []},
    login_rotation => {enabled => 0, window_seconds => 86400, pair_seconds => 30,
        min_pairs => 3, min_platform_switches => 2, distinct_user_agents => 3,
        distinct_platforms => 2, login_paths => []},
    head_scan => {enabled => 0, window_seconds => 60, min_requests => 12,
        distinct_paths => 6, not_found_requests => 4},
    sensitive_scan => {enabled => 0, window_seconds => 60, min_requests => 3,
        distinct_paths => 3, paths => [qw(/.env /.env.local /.env.backup /.env.bak
            /.env.example /.git/config /.git-credentials /.svn/wc.db)]},
    wp_enumeration => {enabled => 0, window_seconds => 60, min_requests => 8,
        distinct_user_agents => 4, distinct_platforms => 2, distinct_author_ids => 3,
        user_api_requests => 1, not_found_requests => 3,
        author_paths => ['/', '/index.php'],
        user_paths => ['/wp-json/wp/v2/users', '/index.php/wp-json/wp/v2/users'],
        rest_routes => ['/wp/v2/users']},
    wp_query_probe => {enabled => 0, window_seconds => 60,
        query_paths => ['/', '/index.php'],
        plugin_prefixes => ['/wp-content/plugins/'],
        query_keys => [qw(wp_query wp_stylesheet_path wp_template_path _wp_current_template_content)]},
    backdoor_probe => {enabled => 0, window_seconds => 60, min_requests => 3,
        distinct_paths => 3, not_found_requests => 2, post_requests => 1,
        entry_paths => ['/', '/index.php', '/favicon.ico'],
        paths => [qw(/wp-content/themes/seotheme/db.php /wp-plain.php
            /wp-content/plugins/fix/up.php /ALFA_DATA/alfacgiapi/perl.alfa /alfacgiapi/perl.alfa
            /wp-content/plugins/apikey/apikey.php /wp-content/plugins/apikey/apikey.php.suspected
            /plugins/content/apismtp/apismtp.php /plugins/content/apismtp/apismtp.php.suspected)]},
    protocol_probe => {enabled => 0, window_seconds => 60,
        post_paths => ['/mcp'], get_paths => ['/sse'], tool_tokens => ['python-httpx'],
        entry_paths => ['/', '/index.php', '/favicon.ico']},
    service_discovery => {enabled => 0, window_seconds => 60, distinct_families => 3},
    operator_association => {enabled => 0, retrospective_enabled => 0, retrospective_months => []},
    # These rules need the complete, explicitly bound corpus. The report builder
    # evaluates them; a single-input CLI run must not pretend to have that context.
    compound_automation => {enabled=>0, window_seconds=>15, distinct_pages=>8,
        metadata_families=>3, quote_max_percent=>10, quote_min_controls=>20, quote_min_sources=>5},
    scheduled_automation => {enabled=>0, min_cycles=>3, min_sources=>3, min_phase_paths=>6,
        min_families=>2, entry_seconds=>1800, max_continuity_percent=>10, aggressive_comparison=>0},
    inferred_scanner => {enabled=>0, window_days=>14, min_sources=>2, months=>[]},
    declared_automation => {enabled=>0, tokens=>[]},
    wp_micro_probe => {enabled=>0, window_seconds=>10, distinct_user_agents=>2, distinct_platforms=>2,
        login_distinct_paths=>3, login_head_paths=>3, login_get_requests=>1,
        post_requests=>3, post_distinct_paths=>3,
        login_paths=>[qw(/wp-login.php /wp/wp-login.php /site/wp-login.php /wordpress/wp-login.php /blog/wp-login.php)],
        post_paths=>['/', '/index.php', '/wp-json/batch/v1'], api_paths=>['/wp-json/batch/v1'],
        entry_paths=>['/', '/index.php']},
    metadata_requests => {enabled=>0, sitemap_patterns=>1,
        paths=>['/robots.txt', '/sitemap.xml', '/sitemap_index.xml', '/wp-sitemap.xml']},
    verification => {max_gap_seconds => 86400},
    limits => {input_bytes => 67108864, line_bytes => 16384, records => 100000,
               groups => 100000, ua_bytes => 4096, target_bytes => 8192},
};

sub defaults { return $JSON->decode($JSON->encode($DEFAULT)); }
# Context radius: a distributed window also depends on coherent POST->GET
# spans (<= w) intersecting it, requiring up to 2w of neighboring evidence.
# The configured detector/grid width stays unchanged.
sub analysis_window {
    my ($class,$config)=@_;my $window=$config->{scanner}{window_seconds};
    for my $rule (qw(behavior probing rapid_scan head_scan sensitive_scan wp_enumeration wp_query_probe backdoor_probe protocol_probe service_discovery)) {
        $window=$config->{$rule}{window_seconds} if $config->{$rule}{enabled} && $config->{$rule}{window_seconds}>$window;
    }
    my $dl=$config->{distributed_login};
    $window=2*$dl->{window_seconds} if $dl->{enabled} && 2*$dl->{window_seconds}>$window;
    my $lr=$config->{login_rotation};
    $window=$lr->{window_seconds} if $lr->{enabled} && $lr->{window_seconds}>$window;
    return $window;
}
sub fixed_limits { return $JSON->decode($JSON->encode($FIXED)); }
sub provider_registry { return $JSON->decode($JSON->encode([$PROVIDER])); }
sub canonical_json { return JSON::PP->new->utf8->canonical->pretty->encode($_[0]); }
sub _bad { die "$_[0]\n"; }
sub _bytes { return length(encode('UTF-8', $_[0])); }
sub _str {
    my ($v) = @_;
    _bad('Expected JSON string') if !defined($v) || ref($v) || $JSON->encode($v) !~ /\A"/;
    return $v;
}
sub _uint {
    my ($v,$max,$min) = @_; $min //= 0;
    _bad('Expected bounded nonnegative JSON integer') if !defined($v) || ref($v)
        || $JSON->encode($v) !~ /\A(?:0|[1-9][0-9]*)\z/ || $v < $min || $v > $max;
    return $v;
}
sub _keys {
    my ($v,@allowed) = @_;
    _bad('Expected JSON object') if ref($v) ne 'HASH';
    my %allowed = map {$_=>1} @allowed;
    _bad('Unknown JSON field') if grep {!$allowed{$_}} keys %$v;
}
sub _array { _bad('Expected bounded JSON array') if ref($_[0]) ne 'ARRAY' || @{$_[0]} > $_[1]; }

# JSON::PP supplies string/Unicode and grammar decoding. This bounded lexical
# preflight additionally rejects duplicate decoded keys and noninteger lexemes.
sub strict_json {
    my ($raw) = @_;
    my $text = decode('UTF-8',$raw,FB_CROAK|LEAVE_SRC);
    my $value = JSON::PP->new->max_depth($FIXED->{json_depth})->decode($text);
    my @stack;
    pos($text) = 0;
    while ((pos($text) // 0) < length($text)) {
        next if $text =~ /\G[\x20\x09\x0A\x0D]+/gc;
        if ($text =~ /\G"/gc) {
            my $begin=pos($text)-1;
            while (1) {
                _bad('Unsupported JSON token') if $text !~ /\G[^"\\]*(["\\])/gc;
                last if $1 eq '"';
                pos($text)=pos($text)+1;
            }
            my $lexeme=substr($text,$begin,pos($text)-$begin);
            if ($text =~ /\G(?=[\x20\x09\x0A\x0D]*:)/gc) {
                my $key = $JSON->decode($lexeme);
                _bad('Duplicate JSON key') if !@stack || !defined($stack[-1]) || $stack[-1]{$key}++;
            }
            next;
        }
        if ($text =~ /\G(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/gc) {
            _bad('Integer JSON lexeme required') if $1 !~ /\A(?:0|[1-9][0-9]{0,9})\z/;
            next;
        }
        if ($text =~ /\G([{}\[\]:,])/gc) {
            my $p=$1;
            push @stack,{} if $p eq '{';
            push @stack,undef if $p eq '[';
            pop @stack if $p eq '}' || $p eq ']';
            next;
        }
        next if $text =~ /\G(?:true|false|null)/gc;
        _bad('Unsupported JSON token');
    }
    return $value;
}

sub literal_ip {
    my ($s)=@_; return if !defined($s) || ref($s) || $s =~ /[^0-9A-Fa-f:.]/;
    for my $af (AF_INET,AF_INET6) {
        my $packed = eval { inet_pton($af,$s) };
        return ($af,$packed) if defined $packed;
    }
    return;
}
sub _host {
    my ($s)=@_; _str($s);
    _bad('Invalid host') if $s =~ /[^A-Za-z0-9.-]/;
    $s =~ tr/A-Z/a-z/; $s =~ s/\.\z//;
    _bad('Invalid host') if !length($s) || length($s)>253 || literal_ip($s);
    for my $label (split /\./,$s,-1) {
        _bad('Invalid host') if length($label)>63 || $label !~ /\A[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\z/;
    }
    return $s;
}
sub normalize_target {
    my ($s)=@_; return if !defined($s) || ref($s);
    $s =~ s/[?#].*\z//s;
    return if $s !~ m{\A/(?!/)} || $s =~ /[^\x20-\x7E]/ || $s =~ /\\/
        || $s =~ /%(?![0-9A-Fa-f]{2})/ || $s =~ /%(?:2[fF]|5[cC])/;
    $s =~ s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
    return if $s =~ /[^\x20-\x7E]|[%?#\\]/ || $s =~ m{//} || $s =~ m{(?:\A|/)\.{1,2}(?:/|\z)};
    return $s;
}
sub marker_matches {
    my ($ua,$token)=@_; return 0 if !defined($ua);
    return $ua =~ /(?:^|[^A-Za-z0-9])\Q$token\E(?=[\x09-\x0D\x20\/;)]|\z)/iaa ? 1:0;
}
sub poc_marker_matches {
    my ($ua)=@_;return 0 if !defined($ua);
    return $ua=~/(?:^|[^A-Za-z0-9])cve-[0-9]{4}-[0-9]{4,7}-poc(?=[\x09-\x0D\x20\/;)]|\z)/iaa?1:0;
}
sub _period {
    my ($o,$from,$until)=@_;
    _uint($o->{$from},$MAX_EPOCH); _uint($o->{$until},$MAX_EPOCH);
    _bad('Reversed evidence period') if $o->{$from}>$o->{$until};
}
sub config {
    my ($class,$raw)=@_;
    _bad('Config byte limit exceeded') if length($raw)>$FIXED->{config_bytes};
    my $c = strict_json($raw); _keys($c,keys %$DEFAULT);
    _uint($c->{schema_version},1,1);
    my $d=defaults();
    for my $key (keys %$d) {
        if (!exists $c->{$key}) { $c->{$key}=$d->{$key}; next; }
        if (ref($d->{$key}) eq 'HASH') {
            my @allowed = keys %{$d->{$key}};
            push @allowed, 'burst_enabled' if $key eq 'distributed_login';
            _keys($c->{$key}, @allowed);
            for my $k (keys %{$d->{$key}}) { $c->{$key}{$k}=$d->{$key}{$k} if !exists $c->{$key}{$k}; }
        }
    }
    _bad('Expected hosts array') if ref($c->{hosts}) ne 'ARRAY'; my %hosts;
    for (@{$c->{hosts}}) { $_=_host($_); _bad('Duplicate host') if $hosts{$_}++; }
    _array($c->{crawler_tokens},$FIXED->{tokens}); my %tokens;
    my %refused=map {lc($_)=>1} qw(Mozilla Chrome Safari Firefox Android AppleWebKit Mobile Version Linux Windows Macintosh Edg Edge OPR Opera);
    for my $token (@{$c->{crawler_tokens}}) {
        _str($token);
        _bad('Invalid crawler token') if length($token)>$FIXED->{token_bytes} || $token !~ /\A[A-Za-z0-9][A-Za-z0-9._-]*\z/;
        _bad('Duplicate or generic browser token') if $tokens{lc($token)}++ || $refused{lc($token)};
    }
    for my $kind (qw(compound_automation scheduled_automation inferred_scanner declared_automation wp_micro_probe metadata_requests)) {
        _uint($c->{$kind}{enabled},1);
    }
    my $mp=$c->{wp_micro_probe};
    _uint($mp->{window_seconds},300,1);_uint($mp->{distinct_user_agents},128,2);
    _uint($mp->{distinct_platforms},5,2);
    _bad('Inconsistent micro-probe browser diversity') if $mp->{distinct_platforms}>$mp->{distinct_user_agents};
    _uint($mp->{login_distinct_paths},128,3);_uint($mp->{login_head_paths},$mp->{login_distinct_paths},3);
    _uint($mp->{login_get_requests},128,1);_uint($mp->{post_requests},128,3);
    _uint($mp->{post_distinct_paths},$mp->{post_requests},3);
    for my $kind (qw(wp_micro_probe metadata_requests)) {
        my $rule=$c->{$kind};
        for my $key ($kind eq 'wp_micro_probe' ? qw(login_paths post_paths api_paths entry_paths) : ('paths')) {
            _array($rule->{$key},$FIXED->{paths});my %seen;
            for my $path (@{$rule->{$key}}) {
                _str($path);my $normal=normalize_target($path);
                _bad('Invalid or duplicate micro-probe/metadata path') if !defined($normal) || $normal ne $path || $seen{$path}++;
                _bad('Login discovery requires wp-login.php locations') if $key eq 'login_paths' && $path!~m{/wp-login\.php\z};
            }
        }
    }
    my %post_paths=map {$_=>1} @{$mp->{post_paths}};
    _bad('Micro-probe API paths must be POST paths') if grep {!$post_paths{$_}} @{$mp->{api_paths}};
    _bad('Enabled micro-probing needs installation and API paths') if $mp->{enabled}
        && (@{$mp->{login_paths}}<$mp->{login_distinct_paths} || @{$mp->{post_paths}}<$mp->{post_distinct_paths} || !@{$mp->{api_paths}});
    _uint($c->{metadata_requests}{sitemap_patterns},1);
    my $ca=$c->{compound_automation};
    _uint($ca->{window_seconds},300,1);_uint($ca->{distinct_pages},2048,2);
    _uint($ca->{metadata_families},3,3);_uint($ca->{quote_max_percent},10,1);
    _uint($ca->{quote_min_controls},100000,1);_uint($ca->{quote_min_sources},10000,1);
    my $sa=$c->{scheduled_automation};
    _uint($sa->{min_cycles},12,3);_uint($sa->{min_sources},10000,3);
    _uint($sa->{min_phase_paths},64,6);_uint($sa->{min_families},3,2);
    _uint($sa->{entry_seconds},3600,1);_uint($sa->{max_continuity_percent},10,0);
    _uint($sa->{aggressive_comparison},1);
    my $is=$c->{inferred_scanner};_uint($is->{window_days},31,1);_uint($is->{min_sources},10000,2);
    _array($is->{months},1200);my %im;
    for (@{$is->{months}}) {_str($_);_bad('Invalid or duplicate inference month') if !/\A(?:19|20|21)[0-9]{2}-(?:0[1-9]|1[0-2])\z/ || $im{$_}++;}
    _array($c->{declared_automation}{tokens},$FIXED->{tokens});my %dt;
    for (@{$c->{declared_automation}{tokens}}) {
        _str($_);_bad('Invalid automation token') if !/\A[A-Za-z0-9][A-Za-z0-9._-]{2,63}\z/ || $refused{lc($_)} || $dt{lc($_)}++;
    }
    my $s=$c->{scanner}; _uint($s->{distinct_paths},$FIXED->{paths},1); _uint($s->{distinct_families},$s->{distinct_paths},1); _uint($s->{window_seconds},$FIXED->{max_window},1);
    my $b=$c->{behavior}; _uint($b->{enabled},1); _uint($b->{window_seconds},$FIXED->{max_window},1);
    _uint($b->{min_requests},$d->{limits}{records},2);
    _uint($b->{distinct_user_agents},$b->{min_requests},2);
    _uint($b->{distinct_platforms},5,2);
    _bad('Behavior platforms exceed user agents') if $b->{distinct_platforms}>$b->{distinct_user_agents};
    _uint($b->{distinct_paths},$FIXED->{paths},2); _uint($b->{not_found_requests},$b->{min_requests},2);
    _bad('Behavior paths exceed requests') if $b->{distinct_paths}>$b->{min_requests};
    my $p=$c->{probing}; _uint($p->{enabled},1); _uint($p->{window_seconds},$FIXED->{max_window},1);
    _uint($p->{min_requests},$d->{limits}{records},2);
    _uint($p->{distinct_user_agents},$p->{min_requests},2);
    _uint($p->{distinct_platforms},5,2);
    _bad('Probing platforms exceed user agents') if $p->{distinct_platforms}>$p->{distinct_user_agents};
    _array($p->{paths},$FIXED->{paths}); my %probe_paths;
    for my $path (@{$p->{paths}}) {
        _str($path); my $normal=normalize_target($path);
        _bad('Invalid or duplicate probing path') if !defined($normal) || $normal ne $path || $probe_paths{$path}++;
    }
    _bad('Enabled probing requires configured paths') if $p->{enabled} && !@{$p->{paths}};
    my $rapid=$c->{rapid_scan}; _uint($rapid->{enabled},1); _uint($rapid->{window_seconds},$FIXED->{max_window},1);
    _uint($rapid->{min_requests},$d->{limits}{records},2);
    _uint($rapid->{distinct_paths},$FIXED->{paths},2);
    _uint($rapid->{not_found_requests},$rapid->{min_requests},2);
    _bad('Rapid scan paths exceed requests') if $rapid->{distinct_paths}>$rapid->{min_requests};
    my $dl=$c->{distributed_login}; _uint($dl->{enabled},1);
    _uint($dl->{burst_enabled},1) if exists $dl->{burst_enabled};
    _uint($dl->{window_seconds},$FIXED->{distributed_max_window},1);
    for my $key (qw(min_requests min_post_requests distinct_user_agents min_source_posts distinct_source_user_agents)) {
        _uint($dl->{$key},$d->{limits}{records},2);
    }
    _uint($dl->{min_sources},$d->{limits}{groups},2);
    _uint($dl->{distinct_platforms},5,2); _uint($dl->{distinct_source_platforms},5,2);
    _uint($dl->{shared_user_agents},$dl->{distinct_source_user_agents},1);
    _bad('Inconsistent distributed-login thresholds') if
        $dl->{min_post_requests}<$dl->{min_sources}*$dl->{min_source_posts} ||
        $dl->{min_requests}<$dl->{min_post_requests}+$dl->{min_sources} ||
        $dl->{distinct_user_agents}>$dl->{min_post_requests} ||
        $dl->{distinct_platforms}>$dl->{distinct_user_agents} ||
        $dl->{distinct_source_user_agents}>$dl->{min_source_posts} ||
        $dl->{distinct_source_platforms}>$dl->{distinct_source_user_agents};
    my %login_paths;
    for my $key (qw(login_paths admin_paths)) {
        _array($dl->{$key},$FIXED->{paths});
        for my $path (@{$dl->{$key}}) {
            _str($path);my $normal=normalize_target($path);
            _bad('Invalid, duplicate or overlapping distributed-login path') if
                !defined($normal) || $normal ne $path || $login_paths{$path}++;
        }
        _bad('Enabled distributed-login detection requires login and admin paths') if $dl->{enabled} && !@{$dl->{$key}};
    }
    my $lr=$c->{login_rotation};
    _uint($lr->{enabled},1); _uint($lr->{window_seconds},$FIXED->{rotation_max_window},1);
    _uint($lr->{pair_seconds},300,1);
    _uint($lr->{min_pairs},int($d->{limits}{records}/2),2);
    _uint($lr->{min_platform_switches},$lr->{min_pairs},2);
    _uint($lr->{distinct_user_agents},$lr->{min_pairs},2);
    _uint($lr->{distinct_platforms},5,2);
    _bad('Inconsistent login-rotation thresholds') if $lr->{pair_seconds}>$lr->{window_seconds}
        || $lr->{distinct_platforms}>$lr->{distinct_user_agents};
    _array($lr->{login_paths},$FIXED->{paths}); my %rotation_paths;
    for my $path (@{$lr->{login_paths}}) {
        _str($path);my $normal=normalize_target($path);
        _bad('Invalid or duplicate login-rotation path') if !defined($normal)
            || $normal ne $path || $rotation_paths{$path}++;
    }
    _bad('Enabled login rotation requires configured login paths') if $lr->{enabled} && !@{$lr->{login_paths}};
    for my $kind (qw(head_scan sensitive_scan wp_enumeration)) {
        my $rule=$c->{$kind};
        _uint($rule->{enabled},1);_uint($rule->{window_seconds},$FIXED->{max_window},1);
        _uint($rule->{min_requests},$d->{limits}{records},2);
        if ($kind ne 'wp_enumeration') {
            _uint($rule->{distinct_paths},$FIXED->{paths},2);
            _bad('Scan paths exceed requests') if $rule->{distinct_paths}>$rule->{min_requests};
        }
        _uint($rule->{not_found_requests},$rule->{min_requests},0) if $kind ne 'sensitive_scan';
        if ($kind eq 'wp_enumeration') {
            _uint($rule->{distinct_user_agents},$rule->{min_requests},2);
            _uint($rule->{distinct_platforms},5,2);
            _uint($rule->{distinct_author_ids},$rule->{min_requests},2);
            _uint($rule->{user_api_requests},$rule->{min_requests},1);
            _bad('Inconsistent enumeration thresholds') if $rule->{distinct_platforms}>$rule->{distinct_user_agents}
                || $rule->{distinct_author_ids}+$rule->{user_api_requests}>$rule->{min_requests};
        }
        for my $key ($kind eq 'sensitive_scan' ? ('paths') : $kind eq 'wp_enumeration' ? qw(author_paths user_paths rest_routes) : ()) {
            _array($rule->{$key},$FIXED->{paths});my %seen;
            for my $path (@{$rule->{$key}}) {
                _str($path);my $normal=normalize_target($path);
                _bad('Invalid or duplicate scan path') if !defined($normal) || $normal ne $path || $seen{$path}++;
            }
        }
        _bad('Enabled sensitive scan requires configured paths') if $kind eq 'sensitive_scan' && $rule->{enabled} && !@{$rule->{paths}};
        _bad('Enabled enumeration requires author and user-API paths') if $kind eq 'wp_enumeration' && $rule->{enabled}
            && (!@{$rule->{author_paths}} || (!@{$rule->{user_paths}} && !@{$rule->{rest_routes}}));
    }
    my $wq=$c->{wp_query_probe};_uint($wq->{enabled},1);
    _uint($wq->{window_seconds},$FIXED->{max_window},1);
    for my $key (qw(query_paths plugin_prefixes query_keys)) {
        _array($wq->{$key},$FIXED->{paths});my %seen;
        for my $value (@{$wq->{$key}}) {
            _str($value);_bad('Duplicate query-probe setting') if $seen{$value}++;
            if ($key eq 'query_keys') {
                _bad('Invalid query-probe key') if $value!~/\A[A-Za-z_][A-Za-z0-9_]{0,63}\z/;
            } else {
                my $normal=normalize_target($value);
                _bad('Invalid query-probe path') if !defined($normal) || $normal ne $value;
                _bad('Plugin prefix must end with slash') if $key eq 'plugin_prefixes' && $value!~m{/\z};
            }
        }
        _bad('Enabled query probing requires paths, prefixes and keys') if $wq->{enabled} && !@{$wq->{$key}};
    }
    for my $kind (qw(backdoor_probe protocol_probe)) {
        my $rule=$c->{$kind};_uint($rule->{enabled},1);
        _uint($rule->{window_seconds},$FIXED->{max_window},1);
        if ($kind eq 'backdoor_probe') {
            _uint($rule->{min_requests},$d->{limits}{records},2);
            _uint($rule->{distinct_paths},$rule->{min_requests},2);
            _uint($rule->{not_found_requests},$rule->{min_requests},2);
            _uint($rule->{post_requests},$rule->{min_requests},1);
        }
        my %seen;
        for my $key ($kind eq 'backdoor_probe' ? qw(paths entry_paths) : qw(post_paths get_paths entry_paths)) {
            _array($rule->{$key},$FIXED->{paths});
            for my $path (@{$rule->{$key}}) {
                _str($path);my $normal=normalize_target($path);
                _bad('Invalid, duplicate or overlapping burst-probe path') if !defined($normal)
                    || $normal ne $path || $seen{$path}++;
            }
            _bad('Enabled burst probing requires configured probe paths') if $key ne 'entry_paths'
                && $rule->{enabled} && !@{$rule->{$key}};
        }
        if ($kind eq 'protocol_probe') {
            _array($rule->{tool_tokens},$FIXED->{tokens});my %tokens;
            for my $token (@{$rule->{tool_tokens}}) {
                _str($token);
                _bad('Invalid protocol tool token') if length($token)>$FIXED->{token_bytes}
                    || $token!~/\A[A-Za-z0-9][A-Za-z0-9._-]*\z/ || $refused{lc($token)} || $tokens{lc($token)}++;
            }
            _bad('Enabled protocol probing requires tool declarations') if $rule->{enabled} && !@{$rule->{tool_tokens}};
        }
    }
    _uint($c->{service_discovery}{enabled},1);
    _uint($c->{service_discovery}{window_seconds},$FIXED->{max_window},1);
    _uint($c->{service_discovery}{distinct_families},4,3);
    my $oa=$c->{operator_association};_uint($oa->{enabled},1);_uint($oa->{retrospective_enabled},1);
    _array($oa->{retrospective_months},1200);my %months;
    for (@{$oa->{retrospective_months}}) {_str($_);_bad('Invalid retrospective month') if !/\A(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])\z/ || $months{$_}++;}
    _uint($c->{verification}{max_gap_seconds},$FIXED->{max_gap});
    for my $k (keys %{$d->{limits}}) { _uint($c->{limits}{$k},$d->{limits}{$k},1); }
    _bad('Field cap exceeds line cap') if $c->{limits}{ua_bytes}>$c->{limits}{line_bytes} || $c->{limits}{target_bytes}>$c->{limits}{line_bytes};
    for my $path (@{$p->{paths}}) {
        _bad('Probing path exceeds target field cap') if _bytes($path)>$c->{limits}{target_bytes};
    }
    for my $path (@{$dl->{login_paths}},@{$dl->{admin_paths}}) {
        _bad('Distributed-login path exceeds target field cap') if _bytes($path)>$c->{limits}{target_bytes};
    }
    _array($c->{exclude},4); my %exclude;
    for (@{$c->{exclude}}) { _str($_); _bad('Invalid exclusion selector') if !/\A(?:declared_crawler_or_tool|verified_crawler|scanner_flagged|suspected_automation)\z/ || $exclude{$_}++; }
    _array($c->{behavior_include},$FIXED->{references}); my %include;
    for (@{$c->{behavior_include}}) { _str($_); _bad('Invalid or duplicate behavior inclusion ID') if !/\A[0-9a-f]{64}\z/ || $include{$_}++; }
    _array($c->{probe_families},$FIXED->{families}); my (%ids,%paths); my $n=0;
    for my $f (@{$c->{probe_families}}) {
        _keys($f,qw(id paths absent_from absent_until)); _str($f->{id});
        _bad('Invalid or duplicate family ID') if $f->{id} !~ /\A[a-z][a-z0-9_-]*\z/ || length($f->{id})>$FIXED->{family_id_bytes} || $ids{$f->{id}}++;
        _period($f,'absent_from','absent_until'); _array($f->{paths},$FIXED->{paths}); _bad('Empty probe family') if !@{$f->{paths}};
        for my $p (@{$f->{paths}}) {
            _str($p); my $normal=normalize_target($p);
            _bad('Invalid or duplicate probe path') if !defined($normal) || $normal ne $p || $paths{$p}++ || ++$n>$FIXED->{paths};
        }
    }
    _array($c->{site_references},$FIXED->{references}); my %refs;
    for my $ref (@{$c->{site_references}}) {
        _keys($ref,qw(path from until)); _str($ref->{path}); _period($ref,'from','until');
        my $p=normalize_target($ref->{path});
        _bad('Invalid or duplicate site reference') if !defined($p) || $p ne $ref->{path} || $refs{$p}++;
    }
    return $c;
}

sub _epoch {
    my ($year,$month,$day,$hour,$minute,$second,$offset)=@_;
    _bad('Invalid timestamp') if $year<1969 || $year>2100 || $month<1 || $month>12 || $hour>23 || $minute>59 || $second>59;
    my $t=timegm($second,$minute,$hour,$day,$month-1,$year);
    my @g=gmtime($t);
    _bad('Invalid calendar date') if $g[3]!=$day || $g[4]!=$month-1 || $g[5]+1900!=$year;
    $t -= $offset;
    _bad('Timestamp outside supported range') if $t<0 || $t>$MAX_EPOCH;
    return $t;
}
sub _rfc3339 {
    my ($s)=@_; _str($s);
    _bad('Expected UTC RFC3339 timestamp') if $s !~ /\A([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z\z/;
    return _epoch($1,$2,$3,$4,$5,$6,0);
}
sub cidr_index {
    my ($prefixes)=@_; my %index;
    for my $cidr (@$prefixes) {
        _str($cidr);
        _bad('Invalid CIDR') if $cidr !~ /\A([^\/]+)\/(0|[1-9][0-9]*)\z/;
        my ($ip,$n)=($1,$2); my ($af,$packed)=literal_ip($ip);
        _bad('Invalid CIDR address or length') if !defined($af) || $n>8*length($packed);
        my $bits=unpack('B*',$packed);
        _bad('Noncanonical CIDR network bits') if substr($bits,$n) =~ /1/;
        $index{$af}{$n}{substr($bits,0,$n)}=1;
    }
    return \%index;
}
sub cidr_contains {
    my ($index,$ip)=@_; my ($af,$packed)=literal_ip($ip); return 0 if !defined($af);
    my $bits=unpack('B*',$packed);
    for my $n (keys %{$index->{$af} || {}}) { return 1 if $index->{$af}{$n}{substr($bits,0,$n)}; }
    return 0;
}
sub snapshot {
    my ($class,$raw,$meta_raw)=@_;
    _bad('Snapshot byte limit exceeded') if length($raw)>$FIXED->{snapshot_bytes} || length($meta_raw)>$FIXED->{attestation_bytes};
    my $meta=strict_json($meta_raw); _keys($meta,qw(provider_id source_url retrieved_at));
    _str($meta->{provider_id}); _str($meta->{source_url});
    _bad('Unregistered provider source') if $meta->{provider_id} ne $PROVIDER->{provider_id} || !grep {$_ eq $meta->{source_url}} @{$PROVIDER->{source_urls}};
    my $t=_rfc3339($meta->{retrieved_at}); my $data=strict_json($raw);
    _keys($data,qw(creationTime prefixes)); _str($data->{creationTime}); _array($data->{prefixes},$FIXED->{prefixes});
    _bad('Empty provider prefix set') if !@{$data->{prefixes}};
    my @prefixes;
    for my $p (@{$data->{prefixes}}) {
        _keys($p,qw(ipv4Prefix ipv6Prefix));
        _bad('Ambiguous provider prefix') if keys(%$p)!=1;
        my ($key)=keys %$p; _str($p->{$key}); my ($af)=literal_ip((split /\//,$p->{$key},2)[0]);
        _bad('Provider prefix family mismatch') if !defined($af) || $af != ($key eq 'ipv4Prefix' ? AF_INET:AF_INET6);
        push @prefixes,$p->{$key};
    }
    return {provider_id=>$PROVIDER->{provider_id},timestamp=>$t,prefix_count=>scalar(@prefixes),index=>cidr_index(\@prefixes),
        provenance=>{%$meta,sha256=>Digest::SHA::sha256_hex($raw),creationTime=>$data->{creationTime},authenticity=>'operator-attested'}};
}
sub _verification {
    my ($self,$r)=@_; return 'unavailable' if !literal_ip($r->{client});
    my $s=$self->{snapshots}; my ($lo,$hi)=(0,scalar(@$s));
    while ($lo<$hi) { my $m=int(($lo+$hi)/2); if ($s->[$m]{timestamp}<$r->{timestamp}) {$lo=$m+1} else {$hi=$m} }
    my $b=$lo<@$s ? $s->[$lo]:undef;
    my $a=defined($b) && $b->{timestamp}==$r->{timestamp} ? $b:($lo ? $s->[$lo-1]:undef);
    return 'unavailable' if !$a || !$b || $b->{timestamp}-$a->{timestamp}>$self->{config}{verification}{max_gap_seconds};
    return cidr_contains($a->{index},$r->{client}) && cidr_contains($b->{index},$r->{client}) ? 'verified':'failed';
}

# Streaming consumers use the same identity rules without accumulating a log or
# applying scanner/exclusion heuristics. Evidence remains operator-attested.
sub evidence_verifier {
    my ($class,$raw,%args)=@_;
    _bad('Evidence bundle byte limit exceeded') if length($raw)>$FIXED->{evidence_bundle_bytes};
    my $bundle=strict_json($raw); _keys($bundle,qw(schema_version snapshots));
    _uint($bundle->{schema_version},1,1); _array($bundle->{snapshots},$FIXED->{snapshots});
    my @snapshots;
    for my $entry (@{$bundle->{snapshots}}) {
        _keys($entry,qw(raw_json attestation_json));
        _str($entry->{raw_json}); _str($entry->{attestation_json});
        push @snapshots,$class->snapshot(encode('UTF-8',$entry->{raw_json}),encode('UTF-8',$entry->{attestation_json}));
    }
    return $class->new(config=>$class->config('{"schema_version":1}'),
        format=>$args{format}//'combined',snapshots=>\@snapshots);
}

sub _actor_labels {
    my ($self,$r)=@_;
    my $claimed=grep {marker_matches($r->{user_agent},$_)} @{$PROVIDER->{ua_tokens}};
    my $outcome=$claimed ? $self->_verification($r):'not_applicable';
    my $declared=$claimed || poc_marker_matches($r->{user_agent});
    for my $token (@{$self->{config}{crawler_tokens}}) {
        $declared=1 if marker_matches($r->{user_agent},$token);
    }
    return {actor=>$outcome eq 'verified' ? 'verified_crawler':$declared ? 'declared_crawler_or_tool':'unknown',
        verification_outcome=>$outcome};
}

sub classify_line {
    my ($self,$raw)=@_;
    return {actor=>'unknown',verification_outcome=>'unavailable'} if !defined($raw) || ref($raw);
    $raw =~ s/\n\z//; $raw =~ s/\r\z//;
    my $r=eval {
        _bad('OVERSIZED_FIELD') if length($raw)>$self->{config}{limits}{line_bytes};
        $self->_parse_line($raw);
    };
    return {actor=>'unknown',verification_outcome=>'unavailable'} if !$r;
    return $self->_actor_labels($r);
}

# Decode Apache's ap_escape_logitem octets once, then validate UTF-8 again.
sub _apache_string {
    my ($s)=@_;
    my %escape=('"'=>'"','\\'=>'\\',b=>"\b",n=>"\n",r=>"\r",t=>"\t",v=>"\x0B");
    $s =~ s{\\(x[0-9A-Fa-f]{2}|["\\bnrtv])}{substr($1,0,1) eq 'x' ? pack('C',hex(substr($1,1))) : $escape{$1}}eg;
    # Unknown backslashes were excluded by the quoted-field grammar.
    return decode('UTF-8',$s,FB_CROAK|LEAVE_SRC);
}
sub _parse_line {
    my ($self,$raw)=@_; my $text=decode('UTF-8',$raw,FB_CROAK|LEAVE_SRC); my $r;
    if ($self->{format} eq 'jsonl') {
        $r=strict_json($raw); _keys($r,qw(timestamp client target user_agent host status method));
        $r->{_agent_observed}=exists($r->{user_agent})?1:0;
        _uint($r->{timestamp},$MAX_EPOCH); _str($r->{client}); _str($r->{target});
        _bad('Empty client') if !length($r->{client});
        _str($r->{user_agent}) if defined $r->{user_agent};
        $r->{user_agent}=undef if defined($r->{user_agent}) && ($r->{user_agent} eq '' || $r->{user_agent} eq '-');
        $r->{host}=_host($r->{host}) if defined $r->{host};
        _uint($r->{status},599,100) if exists $r->{status};
    } else {
        my $q=qr/(?:[^"\\]|\\(?:x[0-9A-Fa-f]{2}|["\\bnrtv]))*/;
        my $tail=$self->{format} eq 'combined' ? qr/[ \t]+"($q)"[ \t]+"($q)"/ : qr//;
        _bad('Unsupported Apache line') if $raw !~ /\A($word)[ \t]+$word[ \t]+$word[ \t]+\[([^\]]+)\][ \t]+"($q)"[ \t]+([1-5][0-9]{2})[ \t]+(?:-|[0-9]+)$tail\z/;
        my ($client,$date,$request,$status,$referer,$ua)=($1,$2,$3,$4,$5,$6);
        $client=decode('UTF-8',$client,FB_CROAK|LEAVE_SRC); $request=_apache_string($request);
        _bad('Unsupported HTTP request') if $request !~ /\A([A-Za-z]+)[ \t]+($word)[ \t]+HTTP\/[0-9]+\.[0-9]+\z/;
        my ($method,$target)=(uc($1),$2);
        _bad('Unsupported Apache timestamp') if $date !~ /\A([0-9]{2})\/([A-Z][a-z]{2})\/([0-9]{4}):([0-9]{2}):([0-9]{2}):([0-9]{2}) ([+-])([0-9]{2})([0-9]{2})\z/;
        my ($day,$month,$year,$hour,$min,$sec,$sign,$oh,$om)=($1,$2,$3,$4,$5,$6,$7,$8,$9);
        my %month; @month{qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec)}=(1..12);
        _bad('Unsupported timestamp offset') if !$month{$month} || $oh>23 || $om>59;
        my $offset=($oh*3600+$om*60)*($sign eq '+'?1:-1);
        my $t=_epoch($year,$month{$month},$day,$hour,$min,$sec,$offset);
        $referer=_apache_string($referer) if defined $referer;
        $ua=_apache_string($ua) if defined $ua;
        $ua=undef if defined($ua) && ($ua eq '' || $ua eq '-');
        $r={timestamp=>$t,client=>$client,target=>$target,user_agent=>$ua,host=>undef,status=>0+$status,method=>$method};
        # Keep only query-free, positive same-site continuity candidates. No
        # external referrer, query, fragment, cookie or credential is exported.
        if (defined($referer) && $referer=~m{\Ahttps?://([A-Za-z0-9.-]+)(/[^?#]*)?(?:[?#].*)?\z}i) {
            my ($rh,$rp)=(lc($1),$2//'/');my $normal=normalize_target($rp);
            if (defined($normal)) {$r->{referrer_host}=$rh;$r->{referrer_path}=$normal;}
        }
    }
    if (exists $r->{method}) {
        _str($r->{method}); _bad('Invalid HTTP method') if $r->{method} !~ /\A[A-Za-z]{1,32}\z/;
        $r->{method}=uc($r->{method});
    }
    _bad('OVERSIZED_FIELD') if _bytes($r->{target})>$self->{config}{limits}{target_bytes}
        || (defined($r->{user_agent}) && _bytes($r->{user_agent})>$self->{config}{limits}{ua_bytes});
    return $r;
}
sub new {
    my ($class,%args)=@_; my $config=$args{config};
    _bad('Unsupported input format') if ($args{format}//'') !~ /\A(?:jsonl|common|combined)\z/;
    my @s=sort {$a->{timestamp}<=>$b->{timestamp}} @{$args{snapshots}||[]};
    _bad('Too many snapshots') if @s>$FIXED->{snapshots};
    my (%times,$prefixes);
    for (@s) { _bad('Duplicate snapshot time') if $times{$_->{provider_id}.':'.$_->{timestamp}}++; $prefixes += $_->{prefix_count}; }
    _bad('Prefix count limit exceeded') if ($prefixes//0)>$FIXED->{prefixes};
    return bless {config=>$config,format=>$args{format},snapshots=>\@s,details=>$args{details}?1:0,
        metadata=>$args{metadata}||{},operator_evidence=>$args{operator_evidence},
        contexts=>{},context_bytes=>0,context_nonblank=>0,digest=>Digest::SHA->new(256),input_bytes=>0,line=>'',line_present=>0,oversized=>0,records=>[],groups_seen=>{},
        hosts=>{map {$_=>1} @{$config->{hosts}}},
        counts=>{lines_total=>0,blank=>0,unparsed=>0,oversized=>0,parsed=>0,host_missing=>0,out_of_scope=>0,analyzed=>0},nonblank=>0},$class;
}
sub feed {
    my ($self,$chunk)=@_; _bad('Input after finish') if $self->{finished};
    $self->{input_bytes}+=length($chunk);
    _bad('Input byte limit exceeded') if $self->{input_bytes}+$self->{context_bytes}>$self->{config}{limits}{input_bytes};
    $self->{digest}->add($chunk);
    my $pos=0;
    while ($pos<length($chunk)) {
        my $end=index($chunk,"\n",$pos); my $last=$end<0?length($chunk):$end;
        my $part=substr($chunk,$pos,$last-$pos); $self->{line_present}=1;
        if (!$self->{oversized}) {
            my $cap=$self->{config}{limits}{line_bytes};
            if (length($self->{line})+length($part)>$cap+1) { $self->{oversized}=1; $self->{line}=''; }
            else {
                $self->{line}.=$part;
                if (length($self->{line})>$cap && substr($self->{line},-1) ne "\r") { $self->{oversized}=1; $self->{line}=''; }
            }
        }
        $self->_line(1) if $end>=0;
        $pos=$end<0?length($chunk):$end+1;
    }
}
# Context is evidence only. It has its own identities and can never change the
# primary digest, physical line numbering, output records or exported input.
sub add_context {
    my ($self,$side,$raw)=@_;
    _bad('Invalid or duplicate context side') if !defined($side) || $side !~ /\A(?:before|after)\z/ || exists($self->{contexts}{$side});
    _bad('Context after finish') if $self->{finished};
    _bad('Invalid context bytes') if !defined($raw) || ref($raw);
    _bad('Combined input byte limit exceeded') if $self->{input_bytes}+$self->{context_bytes}+length($raw)>$self->{config}{limits}{input_bytes};
    my $parser=ref($self)->new(config=>$self->{config},format=>$self->{format},metadata=>$self->{metadata});
    $parser->feed($raw);$parser->_line(0) if $parser->{line_present};
    _bad('Combined record count limit exceeded') if $self->{nonblank}+$self->{context_nonblank}+$parser->{nonblank}>$self->{config}{limits}{records};
    for my $key (keys %{$parser->{groups_seen}}) {$self->{groups_seen}{$key}=1;}
    _bad('Combined group count limit exceeded') if keys(%{$self->{groups_seen}})>$self->{config}{limits}{groups};
    $_->{_context}=1 for @{$parser->{records}};
    $self->{contexts}{$side}={records=>$parser->{records},meta=>{sha256=>$parser->{digest}->hexdigest,bytes=>length($raw),counts=>$parser->{counts},period=>{from=>$parser->{min},until=>$parser->{max}}}};
    $self->{context_bytes}+=length($raw);$self->{context_nonblank}+=$parser->{nonblank};
}
sub _primary_prefix {
    my ($rows)=@_;my @prefix=(0);
    push @prefix,$prefix[-1]+($_->{_context}?0:1) for @$rows;
    return \@prefix;
}
sub _line {
    my ($self,$terminated)=@_; my $c=$self->{counts}; $c->{lines_total}++;
    my $raw=$self->{line}; $raw =~ s/\r\z// if $terminated;
    my $oversized=$self->{oversized} || length($raw)>$self->{config}{limits}{line_bytes};
    $self->{line}=''; $self->{oversized}=0; $self->{line_present}=0;
    if (!$oversized && $raw =~ /\A[\x09-\x0D\x20]*\z/) { $c->{blank}++; return; }
    _bad('Record count limit exceeded') if ++$self->{nonblank}+$self->{context_nonblank}>$self->{config}{limits}{records};
    if ($oversized) { $c->{unparsed}++; $c->{oversized}++; return; }
    my $r=eval {$self->_parse_line($raw)}; my $err=$@;
    if (!$r) { $c->{unparsed}++; $c->{oversized}++ if $err eq "OVERSIZED_FIELD\n"; return; }
    $r->{line_index}=$c->{lines_total}; $r->{request_id}=Digest::SHA::sha256_hex($raw); $c->{parsed}++;
    my $meta=$self->{metadata}{$r->{request_id}};
    if ($meta) {
        # A configured Apache vhost is provenance, not an observed Host header.
        # Do not silently re-key any of the pre-existing detector groups.
        $r->{observed_vhost}=$meta->{vhost};
        $r->{source_format}=$meta->{format};$r->{scheme}=$meta->{scheme};$r->{client_source}=$meta->{client_source};
        $r->{field_observability}={user_agent=>$meta->{user_agent},referrer=>$meta->{referrer}};
        $r->{connection_fields}=$meta->{connection_fields} if exists($meta->{connection_fields});
        $r->{user_agent}=undef if $meta->{user_agent} eq 'unobserved';
    } else {
        $r->{source_format}=$self->{format};
        $r->{field_observability}={user_agent=>defined($r->{user_agent})?'value':
            ($self->{format} eq 'common' || ($self->{format} eq 'jsonl' && !$r->{_agent_observed}))?'unobserved':'absent',referrer=>'unobserved'};
    }
    $self->{min}=$r->{timestamp} if !defined($self->{min}) || $r->{timestamp}<$self->{min};
    $self->{max}=$r->{timestamp} if !defined($self->{max}) || $r->{timestamp}>$self->{max};
    if (defined($r->{user_agent}) && literal_ip($r->{client})) {
        $self->{groups_seen}{$r->{client}."\0".$r->{user_agent}}=1;
        _bad('Group count limit exceeded') if keys(%{$self->{groups_seen}})>$self->{config}{limits}{groups};
    }
    my $hosts=$self->{hosts};
    if (%$hosts && !defined $r->{host}) { $c->{host_missing}++; return; }
    if (%$hosts && !$hosts->{$r->{host}}) { $c->{out_of_scope}++; return; }
    $c->{analyzed}++; push @{$self->{records}},$r;
}
sub _scan {
    my ($self,$groups)=@_; my $cfg=$self->{config}{scanner}; my $sequences=0;
    for my $key (sort keys %$groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups->{$key}}; my $primary=_primary_prefix(\@p);
        my (%paths,%families,@diff); my ($left,$last_end)=(0,undef);
        for my $right (0..$#p) {
            $paths{$p[$right]{normal}}++; $families{$p[$right]{family}}++;
            while ($p[$right]{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {
                delete $paths{$p[$left]{normal}} if --$paths{$p[$left]{normal}}==0;
                delete $families{$p[$left]{family}} if --$families{$p[$left]{family}}==0;
                $left++;
            }
            if (keys(%paths)>=$cfg->{distinct_paths} && keys(%families)>=$cfg->{distinct_families}) {
                $diff[$left]++; $diff[$right+1]--;
                if ($primary->[$right+1]>$primary->[$left]) {
                    $sequences++ if !defined($last_end) || $p[$left]{timestamp}>$last_end;
                    $last_end=$p[$right]{timestamp};
                }
            }
        }
        my $coverage=0;
        for my $i (0..$#p) { $coverage+=$diff[$i]//0; $p[$i]{scanner_flagged}=1 if $coverage>0; }
    }
    return $sequences;
}

# Browser claims are heuristic features, never proof of device, person or bot
# identity. In particular, a shared proxy may legitimately carry diverse UAs.
sub _browser_platform {
    my ($ua)=@_; return if !defined($ua) || $ua !~ /(?:^|[^A-Za-z0-9])(?:Chrome|CriOS|Firefox|FxiOS|Safari|Edg|OPR|Opera)\//iaa;
    return 'ios' if $ua =~ /(?:^|[^A-Za-z0-9])(?:iPhone|iPad|iPod)(?=[^A-Za-z0-9]|\z)/iaa;
    return 'android' if $ua =~ /(?:^|[^A-Za-z0-9])Android(?=[^A-Za-z0-9]|\z)/iaa;
    return 'windows' if $ua =~ /(?:^|[^A-Za-z0-9])Windows(?=[^A-Za-z0-9]|\z)/iaa;
    return 'mac' if $ua =~ /(?:^|[^A-Za-z0-9])Macintosh(?=[^A-Za-z0-9]|\z)/iaa;
    return 'linux' if $ua =~ /(?:^|[^A-Za-z0-9])Linux(?=[^A-Za-z0-9]|\z)/iaa;
    return;
}
sub _behavior {
    my ($self)=@_; my $cfg=$self->{config}{behavior};
    my $result={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>'burst_browser_rotation_path_probing_v1',flagged_requests=>0,
        eligible_requests=>0,insufficient_fields=>0,merged_sequences=>0,flagged_source_groups=>0,
        actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    $_->{suspected_automation}=0 for @{$self->{records}};
    return $result if !$cfg->{enabled};
    my %groups;
    for my $r (@{$self->{records}}) {
        my $platform=_browser_platform($r->{user_agent});
        my ($af,$packed)=literal_ip($r->{client});
        if (!defined($af) || !defined($r->{normal}) || !defined($r->{status}) || !defined($platform)) {
            $r->{_broad_insufficient}=1; $result->{insufficient_fields}++ if !$r->{_context}; next;
        }
        $r->{_broad_eligible}=1;
        $r->{behavior_platform}=$platform; $result->{eligible_requests}++ if !$r->{_context};
        # UA is deliberately absent from the key: variation is tested within a
        # source/host, never pooled across hosts or attributed to every source hit.
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}},$r;
        _bad('Behavior group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $key (sort keys %groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$key}}; my $primary=_primary_prefix(\@p);
        my (%paths,%uas,%platforms,@diff); my ($left,$not_found,$last_end,$assigned_end)=(0,0,undef,-1);
        for my $right (0..$#p) {
            my $r=$p[$right]; $paths{$r->{normal}}++; $uas{$r->{user_agent}}++; $platforms{$r->{behavior_platform}}++;
            $not_found++ if $r->{status}==404;
            while ($r->{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {
                my $old=$p[$left++];
                delete $paths{$old->{normal}} if --$paths{$old->{normal}}==0;
                delete $uas{$old->{user_agent}} if --$uas{$old->{user_agent}}==0;
                delete $platforms{$old->{behavior_platform}} if --$platforms{$old->{behavior_platform}}==0;
                $not_found-- if $old->{status}==404;
            }
            if ($right-$left+1>=$cfg->{min_requests} && keys(%uas)>=$cfg->{distinct_user_agents}
                    && keys(%platforms)>=$cfg->{distinct_platforms} && keys(%paths)>=$cfg->{distinct_paths}
                    && $not_found>=$cfg->{not_found_requests}) {
                $diff[$left]++; $diff[$right+1]--;
                my $proof={from=>$p[$left]{timestamp},until=>$r->{timestamp},requests=>$right-$left+1,
                    distinct_user_agents=>scalar(keys %uas),distinct_platforms=>scalar(keys %platforms),
                    distinct_paths=>scalar(keys %paths),not_found_requests=>$not_found};
                # Left/right endpoints only advance. Assign the first witnessing
                # interval once per request, retaining linear total work.
                my $start=$left>$assigned_end+1?$left:$assigned_end+1;
                $p[$_]{behavior_evidence}=$proof for $start..$right;
                $assigned_end=$right;
                if ($primary->[$right+1]>$primary->[$left]) {
                    $result->{merged_sequences}++ if !defined($last_end) || $p[$left]{timestamp}>$last_end;
                    $last_end=$r->{timestamp};
                }
            }
        }
        my ($coverage,$flagged)=(0,0);
        for my $i (0..$#p) {
            $coverage+=$diff[$i]//0; next if $coverage<=0;
            $p[$i]{suspected_automation}=1; next if $p[$i]{_context}; $result->{flagged_requests}++; $result->{actors}{$p[$i]{actor}}++; $flagged=1;
        }
        $result->{flagged_source_groups}++ if $flagged;
    }
    return $result;
}

# Positive endpoint configuration is deliberately separate from the existing
# absence-attested scanner families. These routes may exist and return 200.
# Only configured-endpoint requests contribute to or receive this flag.
sub _probing {
    my ($self)=@_; my $cfg=$self->{config}{probing};
    my $result={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>'configured_endpoint_rotation_v1',flagged_requests=>0,
        eligible_requests=>0,insufficient_fields=>0,other_path_requests=>0,
        merged_sequences=>0,flagged_source_groups=>0,
        actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    $_->{probing_flagged}=0 for @{$self->{records}};
    return $result if !$cfg->{enabled};
    my %paths=map {$_=>1} @{$cfg->{paths}}; my %groups;
    for my $r (@{$self->{records}}) {
        my $platform=_browser_platform($r->{user_agent});
        my ($af,$packed)=literal_ip($r->{client});
        if (!defined($af) || !defined($r->{normal}) || !defined($r->{status}) || !defined($platform)) {
            $r->{_probing_insufficient}=1; $result->{insufficient_fields}++ if !$r->{_context}; next;
        }
        if (!$paths{$r->{normal}}) { $result->{other_path_requests}++ if !$r->{_context}; next; }
        $r->{_probing_eligible}=1; $r->{behavior_platform}=$platform;
        $result->{eligible_requests}++ if !$r->{_context};
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}},$r;
        _bad('Probing group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $key (sort keys %groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$key}}; my $primary=_primary_prefix(\@p);
        my (%paths,%uas,%platforms,@diff); my ($left,$not_found,$last_end,$assigned_end)=(0,0,undef,-1);
        for my $right (0..$#p) {
            my $r=$p[$right]; $paths{$r->{normal}}++; $uas{$r->{user_agent}}++;
            $platforms{$r->{behavior_platform}}++; $not_found++ if $r->{status}==404;
            while ($r->{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {
                my $old=$p[$left++];
                delete $paths{$old->{normal}} if --$paths{$old->{normal}}==0;
                delete $uas{$old->{user_agent}} if --$uas{$old->{user_agent}}==0;
                delete $platforms{$old->{behavior_platform}} if --$platforms{$old->{behavior_platform}}==0;
                $not_found-- if $old->{status}==404;
            }
            if ($right-$left+1>=$cfg->{min_requests} && keys(%uas)>=$cfg->{distinct_user_agents}
                    && keys(%platforms)>=$cfg->{distinct_platforms}) {
                $diff[$left]++; $diff[$right+1]--;
                my $proof={from=>$p[$left]{timestamp},until=>$r->{timestamp},requests=>$right-$left+1,
                    distinct_user_agents=>scalar(keys %uas),distinct_platforms=>scalar(keys %platforms),
                    distinct_paths=>scalar(keys %paths),not_found_requests=>$not_found};
                my $start=$left>$assigned_end+1?$left:$assigned_end+1;
                $p[$_]{probing_evidence}=$proof for $start..$right;
                $assigned_end=$right;
                if ($primary->[$right+1]>$primary->[$left]) {
                    $result->{merged_sequences}++ if !defined($last_end) || $p[$left]{timestamp}>$last_end;
                    $last_end=$r->{timestamp};
                }
            }
        }
        my ($coverage,$flagged)=(0,0);
        for my $i (0..$#p) {
            $coverage+=$diff[$i]//0; next if $coverage<=0;
            $p[$i]{probing_flagged}=1; next if $p[$i]{_context}; $result->{flagged_requests}++;
            $result->{actors}{$p[$i]{actor}}++; $flagged=1;
        }
        $result->{flagged_source_groups}++ if $flagged;
    }
    return $result;
}
# Content-path bursts are independent of browser identity. Static asset suffixes
# neither contribute to a witness nor receive this request-level flag. A later
# caller may separately apply the explicit whole-IP policy.
sub _rapid_scan {
    my ($self)=@_; my $cfg=$self->{config}{rapid_scan};
    my $result={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>'rapid_content_path_probing_v1',flagged_requests=>0,
        eligible_requests=>0,insufficient_fields=>0,asset_requests=>0,
        merged_sequences=>0,flagged_source_groups=>0,
        actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    $_->{rapid_scan_flagged}=0 for @{$self->{records}};
    return $result if !$cfg->{enabled};
    my %groups;
    for my $r (@{$self->{records}}) {
        my ($af,$packed)=literal_ip($r->{client});
        if (!defined($af) || !defined($r->{normal}) || !defined($r->{status})) {
            $r->{_rapid_insufficient}=1; $result->{insufficient_fields}++ if !$r->{_context}; next;
        }
        if ($r->{normal} =~ /\.(?:css|js|mjs|cjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|woff2?|ttf|otf|eot|mp3|mp4|webm|ogg|wav|pdf|zip|gz|br|rar|7z|tar)\z/iaa) {
            $result->{asset_requests}++ if !$r->{_context}; next;
        }
        $r->{_rapid_eligible}=1; $result->{eligible_requests}++ if !$r->{_context};
        my $platform=_browser_platform($r->{user_agent});
        $r->{behavior_platform}=$platform if defined $platform;
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}},$r;
        _bad('Rapid scan group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $key (sort keys %groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$key}}; my $primary=_primary_prefix(\@p);
        my (%paths,%uas,%platforms,@diff); my ($left,$not_found,$last_end,$assigned_end)=(0,0,undef,-1);
        for my $right (0..$#p) {
            my $r=$p[$right]; $paths{$r->{normal}}++;
            $uas{$r->{user_agent}}++ if defined $r->{user_agent};
            $platforms{$r->{behavior_platform}}++ if defined $r->{behavior_platform};
            $not_found++ if $r->{status}==404;
            while ($r->{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {
                my $old=$p[$left++];
                delete $paths{$old->{normal}} if --$paths{$old->{normal}}==0;
                delete $uas{$old->{user_agent}} if defined($old->{user_agent}) && --$uas{$old->{user_agent}}==0;
                delete $platforms{$old->{behavior_platform}} if defined($old->{behavior_platform}) && --$platforms{$old->{behavior_platform}}==0;
                $not_found-- if $old->{status}==404;
            }
            if ($right-$left+1>=$cfg->{min_requests} && keys(%paths)>=$cfg->{distinct_paths}
                    && $not_found>=$cfg->{not_found_requests}) {
                $diff[$left]++; $diff[$right+1]--;
                my $proof={from=>$p[$left]{timestamp},until=>$r->{timestamp},requests=>$right-$left+1,
                    distinct_user_agents=>scalar(keys %uas),distinct_platforms=>scalar(keys %platforms),
                    distinct_paths=>scalar(keys %paths),not_found_requests=>$not_found};
                my $start=$left>$assigned_end+1?$left:$assigned_end+1;
                $p[$_]{rapid_scan_evidence}=$proof for $start..$right;
                $assigned_end=$right;
                if ($primary->[$right+1]>$primary->[$left]) {
                    $result->{merged_sequences}++ if !defined($last_end) || $p[$left]{timestamp}>$last_end;
                    $last_end=$r->{timestamp};
                }
            }
        }
        my ($coverage,$flagged)=(0,0);
        for my $i (0..$#p) {
            $coverage+=$diff[$i]//0; next if $coverage<=0;
            $p[$i]{rapid_scan_flagged}=1; next if $p[$i]{_context}; $result->{flagged_requests}++;
            $result->{actors}{$p[$i]{actor}}++; $flagged=1;
        }
        $result->{flagged_source_groups}++ if $flagged;
    }
    return $result;
}

# Coherent same-UA spans protect intersecting candidate windows. Context rows
# can supply evidence but cannot contribute to primary request/report counts.
sub _login_diagnostic {
    my ($rows,$from,$until,$reasons,$metrics)=@_;
    for my $r (@$rows) {
        next if $r->{_context};
        _bad('Distributed-login diagnostic membership cap exceeded') if @{$r->{distributed_login_diagnostics}}>=2;
        push @{$r->{distributed_login_diagnostics}},{from=>$from,until=>$until,reasons=>$reasons,%{$metrics||{}}};
    }
}
sub _coherent_window {
    my ($intervals,$from,$until)=@_;my ($low,$high)=(0,scalar(@$intervals));
    while ($low<$high) {my $middle=int(($low+$high)/2);if ($intervals->[$middle][1]<$from) {$low=$middle+1;}else{$high=$middle;}}
    return $low<@$intervals && $intervals->[$low][0]<$until;
}
sub _distributed_login {
    my ($self)=@_;my $cfg=$self->{config}{distributed_login};
    my $out={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>'distributed_login_rotation_v2',flagged_requests=>0,eligible_requests=>0,
        insufficient_fields=>0,other_route_requests=>0,stable_flow_source_groups=>0,
        protected_source_windows=>0,qualified_windows=>0,merged_sequences=>0,flagged_source_groups=>0,
        actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    for my $r (@{$self->{records}}) {$r->{distributed_login_flagged}=0;$r->{distributed_login_diagnostics}=[];}
    if (!$cfg->{enabled}) {
        for my $r (@{$self->{records}}) {_login_diagnostic([$r],$r->{timestamp},$r->{timestamp},['disabled'],{});}
        return $out;
    }
    my %login=map {$_=>1} @{$cfg->{login_paths}};my %admin=map {$_=>1} @{$cfg->{admin_paths}};
    my (%sources,%buckets,%coherent,%flagged,%intervals);my $width=$cfg->{window_seconds};my $source_windows=0;
    for my $r (@{$self->{records}}) {
        my $platform=_browser_platform($r->{user_agent});
        if (!defined($r->{source_key}) || !defined($r->{normal}) || !defined($r->{status}) ||
                !defined($r->{method}) || !defined($platform)) {
            $r->{_distributed_insufficient}=1;$out->{insufficient_fields}++ if !$r->{_context};_login_diagnostic([$r],$r->{timestamp},$r->{timestamp},['insufficient_fields'],{});next;
        }
        my $is_post=$login{$r->{normal}} && $r->{method} eq 'POST';
        my $is_get=($login{$r->{normal}} || $admin{$r->{normal}}) && $r->{method} eq 'GET';
        if (!$is_post && !$is_get) {$out->{other_route_requests}++ if !$r->{_context};_login_diagnostic([$r],$r->{timestamp},$r->{timestamp},['other_route'],{});next;}
        $r->{_distributed_eligible}=1;$r->{_login_post}=$is_post?1:0;
        $r->{behavior_platform}=$platform;$out->{eligible_requests}++ if !$r->{_context};
        my $source=$r->{source_key}."\0".($r->{host}//'');
        push @{$sources{$source}},$r;
        _bad('Distributed-login source group cap exceeded') if keys(%sources)>$self->{config}{limits}{groups};
    }
    for my $source (sort keys %sources) {
        my @rows=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$sources{$source}};
        my (%posts,%head,@pairs);
        for my $r (@rows) {
            my $ua=$r->{user_agent};
            if ($r->{_login_post}) {push @{$posts{$ua}},$r->{timestamp};next;}
            next if !exists $posts{$ua};
            $head{$ua}//=0;
            $head{$ua}++ while $head{$ua}<@{$posts{$ua}} && $r->{timestamp}-$posts{$ua}[$head{$ua}]>$width;
            push @pairs,[$posts{$ua}[$head{$ua}],$r->{timestamp}] if $head{$ua}<@{$posts{$ua}};
        }
        my @merged;
        for my $pair (sort {$a->[0]<=>$b->[0] || $a->[1]<=>$b->[1]} @pairs) {
            if (@merged && $pair->[0]<=$merged[-1][1]) {$merged[-1][1]=$pair->[1] if $pair->[1]>$merged[-1][1];}
            else {push @merged,[@$pair];}
        }
        $coherent{$source}=\@merged;
        $out->{stable_flow_source_groups}++ if @merged && grep {!$_->{_context}} @rows;
        for my $r (@rows) {
            my %seen;
            for my $offset (0,int($width/2)) {
                my $start=floor(($r->{timestamp}-$offset)/$width)*$width+$offset;
                next if $seen{$start}++;
                my $key=($r->{host}//'')."\0".$start;
                if (!exists $buckets{$key}{$source}) {
                    _bad('Distributed-login source-window cap exceeded') if ++$source_windows>$self->{config}{limits}{groups};
                }
                push @{$buckets{$key}{$source}},$r;
                _bad('Distributed-login window group cap exceeded') if keys(%buckets)>$self->{config}{limits}{groups};
            }
        }
    }
    for my $key (sort keys %buckets) {
        my (%active,%post_uas,%source_proof,%source_metrics,%owners,%degree,%shared);
        my (undef,$window_start)=split /\0/,$key,2;my $window_end=$window_start+$width;
        for my $source (sort keys %{$buckets{$key}}) {
            my @rows=@{$buckets{$key}{$source}};my (@posts,%uas,%platforms,$first_post,$follow);
            for my $r (@rows) {
                if ($r->{_login_post}) {
                    push @posts,$r;$uas{$r->{user_agent}}=1;$platforms{$r->{behavior_platform}}=1;
                    $first_post//=$r;
                } elsif ($first_post && !$follow) {$follow=$r;}
            }
            my $metrics={source_requests=>scalar(@rows),source_post_requests=>scalar(@posts),
                source_distinct_user_agents=>scalar(keys %uas),source_distinct_platforms=>scalar(keys %platforms)};
            if (_coherent_window($coherent{$source},$window_start,$window_end)) {
                _login_diagnostic(\@rows,0+$window_start,$window_end-1,['coherent_flow_window'],$metrics);
                $out->{protected_source_windows}++ if grep {!$_->{_context}} @rows;next;
            }
            my @reasons;
            push @reasons,'source_post_count' if @posts<$cfg->{min_source_posts};
            push @reasons,'source_agent_diversity' if keys(%uas)<$cfg->{distinct_source_user_agents};
            push @reasons,'source_platform_diversity' if keys(%platforms)<$cfg->{distinct_source_platforms};
            push @reasons,'source_followup_missing' if !$follow;
            if (@reasons) {_login_diagnostic(\@rows,0+$window_start,$window_end-1,\@reasons,$metrics);next;}
            $source_metrics{$source}=$metrics;
            $active{$source}=1;$post_uas{$source}=\%uas;
            $source_proof{$source}={source_requests=>scalar(@rows),source_post_requests=>scalar(@posts),
                source_distinct_user_agents=>scalar(keys %uas),source_distinct_platforms=>scalar(keys %platforms),
                sequence_post_request_id=>$first_post->{request_id},sequence_post_timestamp=>$first_post->{timestamp},
                sequence_follow_request_id=>$follow->{request_id},sequence_follow_timestamp=>$follow->{timestamp}};
            for my $ua (keys %uas) {push @{$owners{$ua}},$source;$degree{$ua}++;}
        }
        # Peeling is linear in IP-UA edges. A singleton cannot use a removed
        # participant to supply its required peer-shared POST-UA evidence.
        my @queue;
        for my $source (sort keys %active) {
            $shared{$source}=grep {$degree{$_}>=2} keys %{$post_uas{$source}};
            push @queue,$source if $shared{$source}<$cfg->{shared_user_agents};
        }
        for (my $i=0;$i<@queue;$i++) {
            my $source=$queue[$i];next if !delete $active{$source};
            for my $ua (keys %{$post_uas{$source}}) {
                next if --$degree{$ua}!=1;
                my ($peer)=grep {$active{$_}} @{$owners{$ua}};
                if (defined($peer) && --$shared{$peer}<$cfg->{shared_user_agents}) {push @queue,$peer;}
            }
        }
        for my $source (sort keys %source_metrics) {
            next if $active{$source};
            _login_diagnostic($buckets{$key}{$source},0+$window_start,$window_end-1,['peer_agent_evidence'],
                {%{$source_metrics{$source}},source_shared_user_agents=>scalar(grep {$degree{$_}>0} keys %{$post_uas{$source}})});
        }
        my (@pool,%uas,%platforms,%paths);my ($posts,$errors)=(0,0);
        for my $source (sort keys %active) {
            for my $r (@{$buckets{$key}{$source}}) {
                push @pool,$r;$paths{$r->{normal}}=1;$errors++ if $r->{status}==404;
                if ($r->{_login_post}) {$posts++;$uas{$r->{user_agent}}=1;$platforms{$r->{behavior_platform}}=1;}
            }
        }
        my @reasons;
        push @reasons,'campaign_sources' if keys(%active)<$cfg->{min_sources};
        push @reasons,'campaign_requests' if @pool<$cfg->{min_requests};
        push @reasons,'campaign_posts' if $posts<$cfg->{min_post_requests};
        push @reasons,'campaign_agent_diversity' if keys(%uas)<$cfg->{distinct_user_agents};
        push @reasons,'campaign_platform_diversity' if keys(%platforms)<$cfg->{distinct_platforms};
        if (@reasons) {
            for my $source (sort keys %active) {
                _login_diagnostic($buckets{$key}{$source},0+$window_start,$window_end-1,\@reasons,
                    {%{$source_metrics{$source}},source_shared_user_agents=>$shared{$source},
                    requests=>scalar(@pool),post_requests=>$posts,distinct_sources=>scalar(keys %active),
                    distinct_user_agents=>scalar(keys %uas),distinct_platforms=>scalar(keys %platforms)});
            }
            next;
        }
        @pool=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @pool;
        my $proof={from=>$pool[0]{timestamp},until=>$pool[-1]{timestamp},requests=>scalar(@pool),
            post_requests=>$posts,distinct_sources=>scalar(keys %active),distinct_user_agents=>scalar(keys %uas),
            distinct_platforms=>scalar(keys %platforms),distinct_paths=>scalar(keys %paths),not_found_requests=>$errors,
            campaign_id=>Digest::SHA::sha256_hex(join("\n",'distributed_login_rotation_v2',$key,map {$_->{request_id}} @pool))};
        if (grep {!$_->{_context}} @pool) {
            $out->{qualified_windows}++;
            push @{$intervals{$pool[0]{host}//''}},[$proof->{from},$proof->{until}];
        }
        for my $source (sort keys %active) {
            my $witness={%$proof,%{$source_proof{$source}},source_shared_user_agents=>$shared{$source}};
            _login_diagnostic($buckets{$key}{$source},0+$window_start,$window_end-1,['qualified'],$witness);
            for my $r (@{$buckets{$key}{$source}}) {
                next if $r->{distributed_login_flagged};
                $r->{distributed_login_flagged}=1;$r->{distributed_login_evidence}=$witness;
                next if $r->{_context};$out->{flagged_requests}++;$out->{actors}{$r->{actor}}++;$flagged{$source}=1;
            }
        }
    }
    for my $host (keys %intervals) {
        my $end;
        for my $interval (sort {$a->[0]<=>$b->[0] || $a->[1]<=>$b->[1]} @{$intervals{$host}}) {
            $out->{merged_sequences}++ if !defined($end) || $interval->[0]>$end;
            $end=$interval->[1] if !defined($end) || $interval->[1]>$end;
        }
    }
    $out->{flagged_source_groups}=scalar(keys %flagged);return $out;
}

# Slow login sequences: adjacent parsed GET/POST records must share an exact
# configured path and source/host. Alternative exploratory witnesses cover
# diverse POST claims with an in-pair agent change, or repeated OS switches in
# separated visits. Only the original stronger conjunction can expand by IP.
sub _login_rotation {
    my ($self)=@_;my $cfg=$self->{config}{login_rotation};
    my $out={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>'login_pair_platform_rotation_v2',flagged_requests=>0,
        eligible_requests=>0,insufficient_fields=>0,other_path_requests=>0,
        merged_sequences=>0,flagged_source_groups=>0,
        actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    for (@{$self->{records}}) {$_->{login_rotation_flagged}=0;$_->{login_rotation_ip_eligible}=0;}
    return $out if !$cfg->{enabled};
    my %paths=map {$_=>1} @{$cfg->{login_paths}};my %groups;
    for my $r (@{$self->{records}}) {
        my ($af,$packed)=literal_ip($r->{client});
        my $platform=_browser_platform($r->{user_agent});
        if (!defined($af) || !defined($r->{normal}) || !defined($r->{status})
                || !defined($platform) || !defined($r->{method})) {
            $r->{_rotation_insufficient}=1;$out->{insufficient_fields}++ if !$r->{_context};
        } elsif ($paths{$r->{normal}} && $r->{method}=~/\A(?:GET|POST)\z/) {
            $r->{_rotation_eligible}=1;$r->{behavior_platform}=$platform;
            $out->{eligible_requests}++ if !$r->{_context};
        } else {$out->{other_path_requests}++ if !$r->{_context};}
        next if !defined $af;
        # Keep other/insufficient requests as adjacency barriers. Do not pair
        # across an intervening page, asset, unsupported target or missing UA.
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}},$r;
        _bad('Login-rotation group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $key (sort keys %groups) {
        my @rows=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$key}};
        my @pairs;my ($visit,$last_switch_post)=(0,undef);
        for my $i (1..$#rows) {
            my ($get,$post)=@rows[$i-1,$i];
            next if !$get->{_rotation_eligible} || !$post->{_rotation_eligible}
                || $get->{method} ne 'GET' || $post->{method} ne 'POST'
                || $get->{normal} ne $post->{normal}
                || $post->{timestamp}-$get->{timestamp}>$cfg->{pair_seconds};
            my $switched=$get->{behavior_platform} ne $post->{behavior_platform}?1:0;
            if ($switched) {
                $visit++ if !defined($last_switch_post) || $get->{timestamp}-$last_switch_post>$cfg->{pair_seconds};
                $last_switch_post=$post->{timestamp};
            }
            push @pairs,{get=>$get,post=>$post,switched=>$switched,visit=>$visit,
                agent_changed=>$get->{user_agent} ne $post->{user_agent}?1:0};
        }
        my (%uas,%platforms,%visits,@primary);$primary[0]=0;
        for my $i (0..$#pairs) {
            $primary[$i+1]=$primary[$i]+(!$pairs[$i]{get}{_context} || !$pairs[$i]{post}{_context}?1:0);
        }
        my ($left,$switches,$agent_changes,$assigned,$strict_assigned,$last_end)=(0,0,0,-1,-1,undef);
        for my $right (0..$#pairs) {
            my $p=$pairs[$right];$uas{$p->{post}{user_agent}}++;
            $platforms{$p->{post}{behavior_platform}}++;$switches+=$p->{switched};
            $agent_changes+=$p->{agent_changed};$visits{$p->{visit}}++ if $p->{switched};
            while ($p->{post}{timestamp}-$pairs[$left]{get}{timestamp}>$cfg->{window_seconds}) {
                my $old=$pairs[$left++];
                delete $uas{$old->{post}{user_agent}} if --$uas{$old->{post}{user_agent}}==0;
                delete $platforms{$old->{post}{behavior_platform}} if --$platforms{$old->{post}{behavior_platform}}==0;
                $switches-=$old->{switched};
                $agent_changes-=$old->{agent_changed};
                delete $visits{$old->{visit}} if $old->{switched} && --$visits{$old->{visit}}==0;
            }
            my $diverse=$right-$left+1>=$cfg->{min_pairs} && $agent_changes>=1
                && keys(%uas)>=$cfg->{distinct_user_agents} && keys(%platforms)>=$cfg->{distinct_platforms};
            my $repeated=keys(%visits)>=$cfg->{min_platform_switches}
                && keys(%uas)>=$cfg->{distinct_platforms} && keys(%platforms)>=$cfg->{distinct_platforms};
            next if !$diverse && !$repeated;
            my $strict=$diverse && $switches>=$cfg->{min_platform_switches};
            my $proof={from=>$pairs[$left]{get}{timestamp},until=>$p->{post}{timestamp},
                requests=>2*($right-$left+1),pairs=>$right-$left+1,
                platform_switches=>$switches,agent_switches=>$agent_changes,switch_visits=>scalar(keys %visits),
                agent_diversity_witness=>$diverse?1:0,repeated_switch_witness=>$repeated?1:0,
                ip_expansion_eligible=>$strict?1:0,distinct_user_agents=>scalar(keys %uas),
                distinct_platforms=>scalar(keys %platforms),pair_seconds=>$cfg->{pair_seconds}};
            my $start=$left>$assigned+1?$left:$assigned+1;
            for my $i ($start..$right) {
                for my $r (@{$pairs[$i]}{qw(get post)}) {
                    $r->{login_rotation_flagged}=1;$r->{login_rotation_evidence}=$proof;
                }
            }
            $assigned=$right;
            if ($strict) {
                my $first=$left>$strict_assigned+1?$left:$strict_assigned+1;
                for my $i ($first..$right) {
                    for my $r (@{$pairs[$i]}{qw(get post)}) {
                        $r->{login_rotation_ip_eligible}=1;$r->{login_rotation_evidence}=$proof;
                    }
                }
                $strict_assigned=$right;
            }
            if ($primary[$right+1]>$primary[$left]) {
                $out->{merged_sequences}++ if !defined($last_end) || $proof->{from}>$last_end;
                $last_end=$proof->{until};
            }
        }
        my $flagged=0;
        for my $r (@rows) {
            next if !$r->{login_rotation_flagged} || $r->{_context};
            $out->{flagged_requests}++;$out->{actors}{$r->{actor}}++;$flagged=1;
        }
        $out->{flagged_source_groups}++ if $flagged;
    }
    return $out;
}

# Query inspection is deliberately limited to public enumeration shapes. No
# author identifiers or unrelated query values are emitted in the witness.
sub _query_feature {
    my ($s)=@_;return if !defined($s) || $s=~/%(?![0-9A-Fa-f]{2})/;
    $s=~tr/+/ /;$s=~s/%([0-9A-Fa-f]{2})/chr(hex($1))/eg;
    return if $s=~/[^\x20-\x7E]/;return $s;
}
sub _enumeration_features {
    my ($r,$author_paths,$user_paths,$rest_routes)=@_;return if $r->{method} ne 'GET';
    my %value;my ($query)=$r->{target}=~/\?([^#]*)/;
    if (defined $query) {
        my @parts=split /&/,$query,-1;return if @parts>128;
        for my $part (@parts) {
            my ($key,$v)=split /=/,$part,2;$key=_query_feature($key);
            next if !defined($key) || ($key ne 'author' && $key ne 'rest_route');
            return if exists $value{$key};$v=_query_feature($v);return if !defined $v;
            $value{$key}=$v;
        }
    }
    my $author=$author_paths->{$r->{normal}} && defined($value{author})
        && $value{author}=~/\A[1-9][0-9]{0,9}\z/ ? $value{author}:undef;
    my $api=$user_paths->{$r->{normal}} || ($author_paths->{$r->{normal}}
        && defined($value{rest_route}) && $rest_routes->{$value{rest_route}}) ? 1:0;
    return if defined($author) && $api;
    return {author=>$author,api=>$api} if defined($author) || $api;
    return;
}

# Internal query names alone and a plugin readme alone are insufficient.
# A bounded same-source/host window must contain both kinds of request. Only
# those witnessed records are flagged; query values never enter the proof.
sub _wp_query_probe {
    my ($self)=@_;my $cfg=$self->{config}{wp_query_probe};my $kind='wp_query_probe';
    my $out={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>'wp_internal_query_probe_v1',flagged_requests=>0,eligible_requests=>0,
        insufficient_fields=>0,other_path_requests=>0,merged_sequences=>0,
        flagged_source_groups=>0,actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    $_->{wp_query_probe_flagged}=0 for @{$self->{records}};return $out if !$cfg->{enabled};
    my %paths=map {$_=>1} @{$cfg->{query_paths}};my %keys=map {$_=>1} @{$cfg->{query_keys}};my %groups;
    for my $r (@{$self->{records}}) {
        my ($af,$packed)=literal_ip($r->{client});
        if (!defined($af) || !defined($r->{normal}) || !defined($r->{status}) || !defined($r->{method})) {
            $r->{_wp_query_probe_insufficient}=1;$out->{insufficient_fields}++ if !$r->{_context};next;
        }
        my ($query,$plugin)=(0,0);
        if ($r->{method}=~/\A(?:GET|HEAD)\z/) {
            for my $prefix (@{$cfg->{plugin_prefixes}}) {
                $plugin=1 if $r->{normal}=~m{\A\Q$prefix\E[a-zA-Z0-9_-]+/(?:[a-zA-Z0-9_.-]+/)*(?:readme(?:\.(?:txt|md))?|[a-zA-Z0-9_.-]+\.php)\z}iaa;
            }
        }
        if ($paths{$r->{normal}} && $r->{method}=~/\A(?:GET|POST)\z/) {
            my ($raw)=$r->{target}=~/\?([^#]*)/;
            if (defined $raw) {
                my @parts=split /&/,$raw,-1;my (%seen,$ambiguous);
                if (@parts<=128) {
                    for my $part (@parts) {
                        my ($key,$value)=split /=/,$part,2;$key=_query_feature($key);
                        next if !defined($key) || !$keys{$key};
                        $ambiguous=1 if $seen{$key}++ || !defined($value) || !length($value);
                        $query=1;
                    }
                }
                $query=0 if $ambiguous;
            }
        }
        if ((!$query && !$plugin) || ($query && $plugin)) {$out->{other_path_requests}++ if !$r->{_context};next;}
        $r->{_wp_query_probe_eligible}=1;$r->{_wp_query_feature}=$query;$r->{_wp_plugin_feature}=$plugin;
        $out->{eligible_requests}++ if !$r->{_context};
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}},$r;
        _bad('Query-probe group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $group (sort keys %groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$group}};
        my $primary=_primary_prefix(\@p);my (%paths,%uas,%platforms);
        my ($left,$queries,$plugins,$missing,$assigned,$last_end)=(0,0,0,0,-1,undef);
        my $adjust=sub {
            my ($r,$d)=@_;my $platform=_browser_platform($r->{user_agent});
            for my $pair ([\%paths,$r->{normal}],[\%uas,$r->{user_agent}],[\%platforms,$platform]) {
                my ($map,$value)=@$pair;next if !defined $value;
                $map->{$value}+=$d;delete $map->{$value} if !$map->{$value};
            }
            $queries+=$d*$r->{_wp_query_feature};$plugins+=$d*$r->{_wp_plugin_feature};
            $missing+=$d if $r->{status}==404;
        };
        for my $right (0..$#p) {
            my $r=$p[$right];$adjust->($r,1);
            while ($r->{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {$adjust->($p[$left++],-1);}
            next if !$queries || !$plugins;
            my $proof={from=>$p[$left]{timestamp},until=>$r->{timestamp},requests=>$right-$left+1,
                query_requests=>$queries,plugin_requests=>$plugins,distinct_paths=>scalar(keys %paths),
                distinct_user_agents=>scalar(keys %uas),distinct_platforms=>scalar(keys %platforms),
                not_found_requests=>$missing,distinct_author_ids=>0,user_api_requests=>0};
            my $first=$left>$assigned+1?$left:$assigned+1;
            for my $i ($first..$right) {$p[$i]{wp_query_probe_flagged}=1;$p[$i]{wp_query_probe_evidence}=$proof;}
            $assigned=$right;
            if ($primary->[$right+1]>$primary->[$left]) {
                $out->{merged_sequences}++ if !defined($last_end) || $proof->{from}>$last_end;
                $last_end=$proof->{until};
            }
        }
        my $flagged=0;
        for my $r (@p) {
            next if !$r->{wp_query_probe_flagged} || $r->{_context};
            $out->{flagged_requests}++;$out->{actors}{$r->{actor}}++;$flagged=1;
        }
        $out->{flagged_source_groups}++ if $flagged;
    }
    return $out;
}

# Corroborated probe bursts may include configured entry GET/HEAD requests
# in their lookback window. They never supply an IP/month trigger. Unrelated
# paths and entries after the last qualifying probe remain outside the witness.
sub _probe_burst {
    my ($self,$kind)=@_;my $cfg=$self->{config}{$kind};
    my $out={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>$kind.'_burst_v1',flagged_requests=>0,eligible_requests=>0,
        insufficient_fields=>0,other_path_requests=>0,merged_sequences=>0,
        flagged_source_groups=>0,actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    $_->{$kind.'_flagged'}=0 for @{$self->{records}};return $out if !$cfg->{enabled};
    my %entries=map {$_=>1} @{$cfg->{entry_paths}};
    my %paths=map {$_=>1} @{$cfg->{paths}||[]};
    my %posts=map {$_=>1} @{$cfg->{post_paths}||[]};
    my %gets=map {$_=>1} @{$cfg->{get_paths}||[]};my %groups;
    for my $r (@{$self->{records}}) {
        my ($af,$packed)=literal_ip($r->{client});
        if (!defined($af) || !defined($r->{normal}) || !defined($r->{status}) || !defined($r->{method})) {
            $r->{'_'.$kind.'_insufficient'}=1;$out->{insufficient_fields}++ if !$r->{_context};next;
        }
        my $missing=$r->{status}==404 || $r->{status}==410;
        my $post=$posts{$r->{normal}} && $r->{method} eq 'POST'?1:0;
        my $get=$gets{$r->{normal}} && $r->{method} eq 'GET'?1:0;
        my $probe=$kind eq 'backdoor_probe'
            ? ($paths{$r->{normal}} && $r->{method}=~/\A(?:GET|HEAD|POST)\z/ ? 1:0)
            : ($missing && ($post || $get) ? 1:0);
        my $entry=$entries{$r->{normal}} && $r->{method}=~/\A(?:GET|HEAD)\z/ ? 1:0;
        if (!$probe && !$entry) {$out->{other_path_requests}++ if !$r->{_context};next;}
        my $tool=$kind eq 'protocol_probe' && $probe
            && (grep {marker_matches($r->{user_agent},$_)} @{$cfg->{tool_tokens}||[]}) ? 1:0;
        $r->{'_'.$kind.'_feature'}={probe=>$probe,entry=>$entry,missing=>$probe && $missing?1:0,
            post=>$probe && $r->{method} eq 'POST'?1:0,post_endpoint=>$probe && $post?1:0,
            get_endpoint=>$probe && $get?1:0,tool=>$tool};
        $r->{'_'.$kind.'_eligible'}=1;$out->{eligible_requests}++ if !$r->{_context};
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}},$r;
        _bad('Burst-probe group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $group (sort keys %groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$group}};
        my $primary=_primary_prefix(\@p);my (%paths,%probe_paths,%uas,%platforms,%counts);
        my ($left,$assigned,$last_end)=(0,-1,undef);
        my $adjust=sub {
            my ($r,$delta)=@_;my $f=$r->{'_'.$kind.'_feature'};my $platform=_browser_platform($r->{user_agent});
            for my $pair ([\%paths,$r->{normal}],[\%uas,$r->{user_agent}],[\%platforms,$platform],
                    [\%probe_paths,$f->{probe}?$r->{normal}:undef]) {
                my ($map,$value)=@$pair;next if !defined $value;
                $map->{$value}+=$delta;delete $map->{$value} if !$map->{$value};
            }
            $counts{$_}+=$delta*$f->{$_} for qw(probe entry missing post post_endpoint get_endpoint tool);
        };
        for my $right (0..$#p) {
            my $r=$p[$right];$adjust->($r,1);
            while ($r->{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {$adjust->($p[$left++],-1);}
            next if !$r->{'_'.$kind.'_feature'}{probe};
            if ($kind eq 'backdoor_probe') {
                next if $counts{probe}<$cfg->{min_requests} || keys(%probe_paths)<$cfg->{distinct_paths}
                    || $counts{missing}<$cfg->{not_found_requests} || $counts{post}<$cfg->{post_requests};
            } else {
                next if !$counts{post_endpoint} || !$counts{get_endpoint} || !$counts{tool};
            }
            my $proof={from=>$p[$left]{timestamp},until=>$r->{timestamp},requests=>$right-$left+1,
                probe_requests=>$counts{probe},entry_requests=>$counts{entry},
                distinct_probe_paths=>scalar(keys %probe_paths),post_requests=>$counts{post},
                post_endpoint_requests=>$counts{post_endpoint},get_endpoint_requests=>$counts{get_endpoint},
                tool_requests=>$counts{tool},distinct_paths=>scalar(keys %paths),
                distinct_user_agents=>scalar(keys %uas),distinct_platforms=>scalar(keys %platforms),
                not_found_requests=>$counts{missing},distinct_author_ids=>0,user_api_requests=>0};
            my $first=$left>$assigned+1?$left:$assigned+1;
            for my $i ($first..$right) {$p[$i]{$kind.'_flagged'}=1;$p[$i]{$kind.'_evidence'}=$proof;}
            $assigned=$right;
            if ($primary->[$right+1]>$primary->[$left]) {
                $out->{merged_sequences}++ if !defined($last_end) || $proof->{from}>$last_end;
                $last_end=$proof->{until};
            }
        }
        my $flagged=0;
        for my $r (@p) {
            next if !$r->{$kind.'_flagged'} || $r->{_context};
            $out->{flagged_requests}++;$out->{actors}{$r->{actor}}++;$flagged=1;
        }
        $out->{flagged_source_groups}++ if $flagged;
    }
    return $out;
}

# These independent opt-in rules describe bounded observed patterns, not
# component absence, authentication outcomes or the intent of the operator.
sub _service_family {
    my ($path)=@_;return if !defined($path);
    # Registry service-manifests-v1. Aliases never provide independent votes.
    return 'openapi' if $path=~m{\A/(?:[A-Za-z0-9_.-]+/)*(?:openapi(?:\.(?:json|ya?ml))?|swagger\.json)\z};
    return 'mcp' if $path=~m{\A/(?:\.well-known/)?mcp(?:\.json)?\z};
    return 'ai_plugin' if $path=~m{\A/(?:\.well-known/)?ai-plugin\.json\z};
    return 'llm_description' if $path=~m{\A/(?:\.well-known/)?(?:ai|llms|llms-full)\.txt\z};
    return;
}
sub _service_discovery {
    my ($self)=@_;my $cfg=$self->{config}{service_discovery};my $kind='service_discovery';
    my $out={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,rule_id=>'service_manifests_v1',
        registry_id=>'service-manifests-v1',flagged_requests=>0,eligible_requests=>0,insufficient_fields=>0,
        merged_sequences=>0,flagged_source_groups=>0,actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    $_->{service_discovery_flagged}=0 for @{$self->{records}};return $out if !$cfg->{enabled};
    my %groups;
    for my $r (@{$self->{records}}) {
        my ($af,$packed)=VStats::OperatorEvidence::canonical_ip($r->{client});
        my $vhost=$r->{observed_vhost}//$r->{host};
        if (!defined($af) || !defined($vhost) || !defined($r->{user_agent}) || !defined($r->{method})
                || !defined($r->{status}) || !defined($r->{normal}) || $r->{field_observability}{user_agent} ne 'value') {
            $r->{_service_discovery_insufficient}=1;$out->{insufficient_fields}++ if !$r->{_context};next;
        }
        my $family=_service_family($r->{normal});
        next if !defined($family) || $r->{method}!~/\A(?:GET|HEAD)\z/ || ($r->{status}!=404 && $r->{status}!=410);
        $r->{_service_family}=$family;$r->{_service_discovery_eligible}=1;$out->{eligible_requests}++ if !$r->{_context};
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".$vhost."\0".$r->{user_agent}}},$r;
        _bad('Service-discovery group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $group (sort keys %groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$group}};
        my (%families,$left,$assigned,$last_end);$left=0;$assigned=-1;my $prefix=_primary_prefix(\@p);
        for my $right (0..$#p) {
            $families{$p[$right]{_service_family}}++;
            while ($p[$right]{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {
                my $family=$p[$left++]{_service_family};delete $families{$family} if !--$families{$family};
            }
            next if keys(%families)<$cfg->{distinct_families};
            my $proof={from=>$p[$left]{timestamp},until=>$p[$right]{timestamp},requests=>$right-$left+1,
                distinct_families=>scalar(keys %families),families=>[sort keys %families],registry_id=>'service-manifests-v1',
                not_found_requests=>$right-$left+1};
            my $first=$left>$assigned+1?$left:$assigned+1;
            for my $i ($first..$right) {$p[$i]{service_discovery_flagged}=1;$p[$i]{service_discovery_evidence}=$proof;}
            $assigned=$right;
            if ($prefix->[$right+1]>$prefix->[$left]) {
                $out->{merged_sequences}++ if !defined($last_end) || $proof->{from}>$last_end;$last_end=$proof->{until};
            }
        }
        my $flagged=0;
        for my $r (@p) {next if !$r->{service_discovery_flagged} || $r->{_context};$out->{flagged_requests}++;$out->{actors}{$r->{actor}}++;$flagged=1;}
        $out->{flagged_source_groups}++ if $flagged;
    }
    return $out;
}
sub input_metadata {
    my ($class,$raw)=@_;_bad('Observability metadata exceeds byte limit') if length($raw)>33554432;
    my $v=strict_json($raw);_keys($v,qw(schema_version records));_uint($v->{schema_version},1,1);
    _bad('Invalid observability metadata') if ref($v->{records}) ne 'HASH' || keys(%{$v->{records}})>300000;
    for my $id (keys %{$v->{records}}) {
        _bad('Invalid observability request ID') if $id!~/\A[a-f0-9]{64}\z/;
        my $m=$v->{records}{$id};_keys($m,qw(format vhost scheme client_source user_agent referrer connection_fields));
        _bad('Invalid source format') if ($m->{format}//'')!~/\A(?:common|combined|ambiguous)\z/;
        $m->{vhost}=_host($m->{vhost}) if defined($m->{vhost});
        _bad('Invalid source scheme') if ($m->{scheme}//'')!~/\A(?:http|https|unknown)\z/;
        _bad('Invalid client provenance') if ($m->{client_source}//'')!~/\A(?:socket_peer|trusted_proxy|unknown)\z/;
        for my $key (qw(user_agent referrer)) {_bad('Invalid field observability') if ($m->{$key}//'')!~/\A(?:value|absent|unobserved)\z/;}
        if (exists($m->{connection_fields}) && defined($m->{connection_fields})) {
            my $f=$m->{connection_fields};_keys($f,qw(remote_port keepalive fetch_site fetch_mode fetch_dest platform));
            _uint($f->{remote_port},65535,1);_uint($f->{keepalive},1000000);
            for my $k (qw(fetch_site fetch_mode fetch_dest platform)) {
                _str($f->{$k});_bad('Invalid connection header category') if $f->{$k}!~/\A[A-Za-z0-9_-]{0,32}\z/;
            }
        }
    }
    return $v->{records};
}
sub _low_volume_scan {
    my ($self,$kind)=@_;my $cfg=$self->{config}{$kind};
    my $out={enabled=>$cfg->{enabled}?JSON::PP::true:JSON::PP::false,
        rule_id=>$kind.'_v1',flagged_requests=>0,eligible_requests=>0,
        insufficient_fields=>0,other_path_requests=>0,merged_sequences=>0,
        flagged_source_groups=>0,actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    $_->{$kind.'_flagged'}=0 for @{$self->{records}};return $out if !$cfg->{enabled};
    my %paths=map {$_=>1} @{$cfg->{paths}||[]};
    my %authors=map {$_=>1} @{$cfg->{author_paths}||[]};
    my %users=map {$_=>1} @{$cfg->{user_paths}||[]};
    my %routes=map {$_=>1} @{$cfg->{rest_routes}||[]};my %groups;
    for my $r (@{$self->{records}}) {
        my ($af,$packed)=literal_ip($r->{client});my $platform=_browser_platform($r->{user_agent});
        if (!defined($af) || !defined($r->{normal}) || !defined($r->{status}) || !defined($r->{method})
                || ($kind eq 'wp_enumeration' && !defined($platform))) {
            $r->{'_'.$kind.'_insufficient'}=1;$out->{insufficient_fields}++ if !$r->{_context};next;
        }
        my $feature;
        if ($kind eq 'head_scan') {
            next if $r->{method} ne 'HEAD';
            if ($r->{normal}=~/\.(?:css|js|mjs|cjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|tiff?|woff2?|ttf|otf|eot|mp3|mp4|webm|ogg|wav|pdf|zip|gz|br|rar|7z|tar)\z/iaa) {
                $out->{other_path_requests}++ if !$r->{_context};next;
            }
        } elsif ($kind eq 'sensitive_scan') {
            if (!$paths{$r->{normal}} || $r->{method}!~/\A(?:GET|HEAD)\z/) {
                $out->{other_path_requests}++ if !$r->{_context};next;
            }
        } else {
            $feature=_enumeration_features($r,\%authors,\%users,\%routes);
            if (!$feature) {$out->{other_path_requests}++ if !$r->{_context};next;}
            $r->{_enumeration_feature}=$feature;
        }
        $r->{'_'.$kind.'_eligible'}=1;$r->{behavior_platform}=$platform if defined $platform;
        $out->{eligible_requests}++ if !$r->{_context};
        push @{$groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}},$r;
        _bad('Low-volume scan group count limit exceeded') if keys(%groups)>$self->{config}{limits}{groups};
    }
    for my $key (sort keys %groups) {
        my @p=sort {$a->{timestamp}<=>$b->{timestamp} || $a->{_order}<=>$b->{_order}} @{$groups{$key}};
        my $primary=_primary_prefix(\@p);my (%paths,%uas,%platforms,%ids);
        my ($left,$not_found,$apis,$assigned,$last_end)=(0,0,0,-1,undef);
        my $adjust=sub {
            my ($r,$delta)=@_;
            for my $pair ([\%paths,$r->{normal}],[\%uas,$r->{user_agent}],[\%platforms,$r->{behavior_platform}],
                    [\%ids,($r->{_enumeration_feature}||{})->{author}]) {
                my ($map,$value)=@$pair;next if !defined $value;
                $map->{$value}+=$delta;delete $map->{$value} if !$map->{$value};
            }
            $not_found+=$delta if $r->{status}==404;
            $apis+=$delta if ($r->{_enumeration_feature}||{})->{api};
        };
        for my $right (0..$#p) {
            my $r=$p[$right];$adjust->($r,1);
            while ($r->{timestamp}-$p[$left]{timestamp}>$cfg->{window_seconds}) {$adjust->($p[$left++],-1);}
            next if $right-$left+1<$cfg->{min_requests};
            if ($kind eq 'wp_enumeration') {
                next if keys(%ids)<$cfg->{distinct_author_ids} || $apis<$cfg->{user_api_requests}
                    || keys(%uas)<$cfg->{distinct_user_agents} || keys(%platforms)<$cfg->{distinct_platforms}
                    || $not_found<$cfg->{not_found_requests};
            } else {
                next if keys(%paths)<$cfg->{distinct_paths};
                next if $kind eq 'head_scan' && $not_found<$cfg->{not_found_requests};
            }
            my $proof={from=>$p[$left]{timestamp},until=>$r->{timestamp},requests=>$right-$left+1,
                distinct_paths=>scalar(keys %paths),distinct_user_agents=>scalar(keys %uas),
                distinct_platforms=>scalar(keys %platforms),not_found_requests=>$not_found,
                distinct_author_ids=>scalar(keys %ids),user_api_requests=>$apis};
            my $start=$left>$assigned+1?$left:$assigned+1;
            for my $i ($start..$right) {$p[$i]{$kind.'_flagged'}=1;$p[$i]{$kind.'_evidence'}=$proof;}
            $assigned=$right;
            if ($primary->[$right+1]>$primary->[$left]) {
                $out->{merged_sequences}++ if !defined($last_end) || $proof->{from}>$last_end;
                $last_end=$proof->{until};
            }
        }
        my $flagged=0;
        for my $r (@p) {
            next if !$r->{$kind.'_flagged'} || $r->{_context};
            $out->{flagged_requests}++;$out->{actors}{$r->{actor}}++;$flagged=1;
        }
        $out->{flagged_source_groups}++ if $flagged;
    }
    return $out;
}

sub finish {
    my ($self)=@_; _bad('Already finished') if $self->{finished};
    $self->_line(0) if $self->{line_present}; $self->{finished}=1;
    _bad('No parsed records') if !$self->{counts}{parsed};
    _bad('No in-scope records') if !$self->{counts}{analyzed};
    my $primary_records=$self->{records};my @combined;
    for my $side (qw(before after)) {
        for my $r (@{$self->{contexts}{$side}{records}||[]}) {
            _bad('Context overlaps primary input period') if $side eq 'before' ? $r->{timestamp}>=$self->{min} : $r->{timestamp}<=$self->{max};
        }
    }
    my $context_window=ref($self)->analysis_window($self->{config});
    my @before=grep {$_->{timestamp}>=$self->{min}-$context_window} @{$self->{contexts}{before}{records}||[]};
    my @after=grep {$_->{timestamp}<=$self->{max}+$context_window} @{$self->{contexts}{after}{records}||[]};
    $self->{contexts}{before}{meta}{used_analyzed_records}=scalar(@before) if exists($self->{contexts}{before}{meta});
    $self->{contexts}{after}{meta}{used_analyzed_records}=scalar(@after) if exists($self->{contexts}{after}{meta});
    @combined=(@before,@$primary_records,@after);
    my ($analysis_min,$analysis_max)=($self->{min},$self->{max});
    for my $i (0..$#combined) {
        $combined[$i]{_order}=$i;
        $analysis_min=$combined[$i]{timestamp} if $combined[$i]{timestamp}<$analysis_min;
        $analysis_max=$combined[$i]{timestamp} if $combined[$i]{timestamp}>$analysis_max;
    }
    local $self->{records}=\@combined;
    my $cfg=$self->{config}; my (%paths,@active,@inactive,%exempt);
    for my $r (@{$cfg->{site_references}}) { $exempt{$r->{path}}=1 if $r->{from}<=$analysis_max && $r->{until}>=$analysis_min; }
    for my $f (@{$cfg->{probe_families}}) {
        if ($f->{absent_from}<=$analysis_min && $f->{absent_until}>=$analysis_max) {
            push @active,$f->{id}; for (@{$f->{paths}}) {$paths{$_}=$f->{id} if !$exempt{$_}};
        } else { push @inactive,{id=>$f->{id},reason=>'absence attestation does not cover entire used evidence period'}; }
    }
    my %actors=map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler);
    my %verification=map {$_=>0} qw(verified failed unavailable not_applicable);
    my (%groups,$insufficient,$unsupported); $insufficient=$unsupported=0;
    for my $r (@{$self->{records}}) {
        my $labels=$self->_actor_labels($r);
        $r->{actor}=$labels->{actor};
        $r->{verification_outcome}=$labels->{verification_outcome}; $r->{scanner_flagged}=0;
        $actors{$r->{actor}}++ if !$r->{_context}; $verification{$r->{verification_outcome}}++ if !$r->{_context};
        my $normal=normalize_target($r->{target}); $unsupported++ if !defined($normal) && !$r->{_context};
        $r->{normal}=$normal if defined $normal;
        $r->{browser_claim_platform}=_browser_platform($r->{user_agent});
        my @utc=gmtime($r->{timestamp});
        $r->{source_month}=sprintf('%04d-%02d',$utc[5]+1900,$utc[4]+1);
        my ($source_af,$source_packed)=literal_ip($r->{client});
        if (defined $source_af) {
            $r->{source_key}=(length($source_packed)==4?'4:':'6:').unpack('H*',$source_packed);
            $r->{source_month_key}=$r->{source_month}.'|'.$r->{source_key};
        }
        if (!defined($r->{user_agent}) || !literal_ip($r->{client})) { $insufficient++ if !$r->{_context}; next; }
        if (defined($normal) && exists($paths{$normal})) {
            $r->{normal}=$normal; $r->{family}=$paths{$normal};
            push @{$groups{$r->{client}."\0".$r->{user_agent}}},$r;
        }
    }
    my $sequences=$self->_scan(\%groups);
    my $broad=$self->_behavior; my $probing=$self->_probing; my $rapid=$self->_rapid_scan; my $distributed=$self->_distributed_login; my $rotation=$self->_login_rotation;
    my @extra_kinds=qw(head_scan sensitive_scan wp_enumeration wp_query_probe backdoor_probe protocol_probe service_discovery);
    my @extra=map {$_ eq 'service_discovery'?$self->_service_discovery:$_ eq 'wp_query_probe'?$self->_wp_query_probe:
        /\A(?:backdoor_probe|protocol_probe)\z/?$self->_probe_burst($_):$self->_low_volume_scan($_)} @extra_kinds;
    $self->{records}=$primary_records;
    my $behavior={enabled=>($broad->{enabled} || $probing->{enabled} || $rapid->{enabled} || $distributed->{enabled} || $rotation->{enabled})?JSON::PP::true:JSON::PP::false,
        rule_id=>'behavior_union_v8',broad_rule=>$broad,probing_rule=>$probing,rapid_scan_rule=>$rapid,distributed_login_rule=>$distributed,login_rotation_rule=>$rotation,
        broad_flagged_requests=>$broad->{flagged_requests},probing_flagged_requests=>$probing->{flagged_requests},
        rapid_scan_flagged_requests=>$rapid->{flagged_requests},distributed_login_flagged_requests=>$distributed->{flagged_requests},login_rotation_flagged_requests=>$rotation->{flagged_requests},
        overlap_requests=>0,flagged_requests=>0,eligible_requests=>0,insufficient_fields=>0,
        merged_sequences=>$broad->{merged_sequences}+$probing->{merged_sequences}+$rapid->{merged_sequences}+$distributed->{merged_sequences}+$rotation->{merged_sequences},flagged_source_groups=>0,
        actors=>{map {$_=>0} qw(unknown declared_crawler_or_tool verified_crawler)}};
    for my $i (0..$#extra_kinds) {
        my $kind=$extra_kinds[$i];my $rule=$extra[$i];
        $behavior->{enabled}=JSON::PP::true if $rule->{enabled};
        $behavior->{$kind.'_rule'}=$rule;$behavior->{$kind.'_flagged_requests'}=$rule->{flagged_requests};
        $behavior->{merged_sequences}+=$rule->{merged_sequences};
    }
    my %behavior_groups;
    for my $r (@{$self->{records}}) {
        $r->{broad_probing_flagged}=$r->{suspected_automation};
        my $extra_flags=0;my ($extra_eligible,$extra_insufficient)=(0,0);
        for my $kind (@extra_kinds) {
            $extra_flags+=$r->{$kind.'_flagged'};
            $extra_eligible=1 if $r->{'_'.$kind.'_eligible'};
            $extra_insufficient=1 if $r->{'_'.$kind.'_insufficient'};
        }
        $behavior->{overlap_requests}++ if $r->{broad_probing_flagged}+$r->{probing_flagged}+$r->{rapid_scan_flagged}+$r->{distributed_login_flagged}+$r->{login_rotation_flagged}+$extra_flags>=2;
        $r->{suspected_automation}=1 if $r->{probing_flagged} || $r->{rapid_scan_flagged} || $r->{distributed_login_flagged} || $r->{login_rotation_flagged} || $extra_flags;
        $r->{ip_expansion_eligible}=($r->{broad_probing_flagged} || $r->{probing_flagged} || $r->{rapid_scan_flagged}
            || $r->{distributed_login_flagged} || $r->{login_rotation_ip_eligible}
            || $r->{head_scan_flagged} || $r->{sensitive_scan_flagged} || $r->{wp_enumeration_flagged})?JSON::PP::true:JSON::PP::false;
        $behavior->{eligible_requests}++ if $r->{_broad_eligible} || $r->{_probing_eligible} || $r->{_rapid_eligible} || $r->{_distributed_eligible} || $r->{_rotation_eligible} || $extra_eligible;
        $behavior->{insufficient_fields}++ if $r->{_broad_insufficient} || $r->{_probing_insufficient} || $r->{_rapid_insufficient} || $r->{_distributed_insufficient} || $r->{_rotation_insufficient} || $extra_insufficient;
        next if !$r->{suspected_automation};
        $behavior->{flagged_requests}++; $behavior->{actors}{$r->{actor}}++;
        my ($af,$packed)=literal_ip($r->{client});
        $behavior_groups{$af.':'.unpack('H*',$packed)."\0".($r->{host}//'')}=1;
    }
    $behavior->{flagged_source_groups}=scalar(keys %behavior_groups);
    my ($flagged,$excluded,$included)=(0,0,0); my %exclude=map {$_=>1} @{$cfg->{exclude}};
    my %operator_counts=map {$_=>0} qw(dated_association_requests historical_candidate_requests excluded_dated_requests excluded_historical_requests);
    my %retrospective_months=map {$_=>1} @{$cfg->{operator_association}{retrospective_months}};
    my %include=map {$_=>1} @{$cfg->{behavior_include}};
    for my $r (@{$self->{records}}) {
        $flagged++ if $r->{scanner_flagged};
        my $proof=$self->{operator_evidence}?$self->{operator_evidence}->association($r):undef;
        $r->{operator_association}=$proof if $proof;
        $r->{operator_inference_candidate}=$self->{operator_evidence}->inference_candidate($r) if $self->{operator_evidence};
        $operator_counts{$proof->{state}.'_requests'}++ if $proof;
        my $oa=$cfg->{operator_association};
        $r->{operator_excluded}=($proof && %exclude && $proof->{state} eq 'dated_association' && $oa->{enabled})?1:0;
        $r->{operator_inferred_excluded}=($proof && %exclude && $proof->{state} eq 'historical_candidate'
            && $oa->{retrospective_enabled} && $retrospective_months{$r->{source_month}})?1:0;
        if ($r->{operator_excluded}) {$operator_counts{$proof->{state} eq 'dated_association'?'excluded_dated_requests':'excluded_historical_requests'}++;}
        $operator_counts{excluded_historical_requests}++ if $r->{operator_inferred_excluded};
        $r->{behavior_included}=$r->{suspected_automation} && $include{$r->{request_id}} ? 1:0;
        $included++ if $r->{behavior_included};
        $r->{excluded}=($r->{operator_excluded} || $exclude{$r->{actor}} || ($exclude{scanner_flagged} && $r->{scanner_flagged})
            || ($exclude{suspected_automation} && $r->{suspected_automation} && !$r->{behavior_included}))?1:0;
        $excluded++ if $r->{excluded};
    }
    $behavior->{inclusion_overrides}=$included;
    my $nondefault=grep {$cfg->{scanner}{$_}!=$DEFAULT->{scanner}{$_}} keys %{$cfg->{scanner}};
    my $report={schema_version=>1,algorithm_id=>$ALGORITHM,
        config_sha256=>Digest::SHA::sha256_hex($ALGORITHM."\n".JSON::PP->new->utf8->canonical->encode($cfg)),
        analysis_context=>{map {$_=>$self->{contexts}{$_}{meta}} grep {exists($self->{contexts}{$_}{meta})} qw(before after)},analysis_period=>{from=>$analysis_min,until=>$analysis_max},
        input_sha256=>$self->{digest}->hexdigest,input=>{format=>$self->{format},bytes=>$self->{input_bytes},period=>{from=>$self->{min},until=>$self->{max}},
            host_policy=>@{$cfg->{hosts}}?'configured hosts enforced; missing host excluded':'all parsed hosts; aliases inseparable for hostless records',hosts=>$cfg->{hosts}},
        effective=>{scanner=>$cfg->{scanner},scanner_nondefault=>$nondefault?JSON::PP::true:JSON::PP::false,behavior=>$cfg->{behavior},probing=>$cfg->{probing},rapid_scan=>$cfg->{rapid_scan},distributed_login=>$cfg->{distributed_login},login_rotation=>$cfg->{login_rotation},(map {$_=>$cfg->{$_}} @extra_kinds),behavior_include=>$cfg->{behavior_include},verification=>$cfg->{verification},limits=>$cfg->{limits},
            status=>'Thresholds, continuity gaps and resource caps are heuristic assumptions; detection accuracy is unmeasured',crawler_tokens=>$cfg->{crawler_tokens}},
        counts=>{%{$self->{counts}}},actors=>\%actors,verification_outcomes=>\%verification,scanner_flagged_requests=>$flagged,merged_scanner_sequences=>$sequences,
        scanner_insufficient_fields=>$insufficient,unsupported_targets=>$unsupported,behavior=>$behavior,
        probes=>{active_families=>\@active,inactive_families=>\@inactive,exempt_paths=>[sort keys %exempt]},
        provider_snapshots=>[map {$_->{provenance}} @{$self->{snapshots}}],
        operator_evidence=>{counts=>\%operator_counts,sha256=>$self->{operator_evidence}?$self->{operator_evidence}{sha256}:undef,
            limits=>'Operator association is dated DNS evidence, not authentication or intent. Retrospective inference is separate, opt-in and limited to selected UTC months.'},
        observability_sha256=>Digest::SHA::sha256_hex(JSON::PP->new->utf8->canonical->encode($self->{metadata})),
        limitations=>[
            'Actor labels are separate from scanner flags; unknown is neither verified human nor bot. Counts are requests, not visitors or AWStats visits.',
            'Verified means verified against operator-attested published-range snapshots, not cryptographic source authentication. Bracketing assumes range continuity and does not prove uninterrupted ownership.',
            'Historical requests without covering archived evidence remain unavailable. IPv4-mapped IPv6 is not converted to IPv4; literal-IP acceptance follows platform inet_pton.',
            'Scanner flags describe qualifying probe requests, not intent or people. Shared IPs/UA and duplicate or overlapping input can affect results. Supply one nonoverlapping stable site snapshot.',
            'Suspected automation is the union of optional broad path/404 probing, configured endpoint probing, rapid content-path/404 probing, distributed login probing, login browser rotation, HEAD sweeps, configured sensitive-file probing, WordPress enumeration, WordPress query probing, backdoor path probing, protocol endpoint discovery and multi-family service discovery, not verified crawler identity. Broad and endpoint rules require browser/platform diversity; rapid scanning requires neither browser identity nor rotation and excludes static asset suffixes. Each requires its own coincident conditions in a source/host window. Endpoint probing uses configured paths without an absence or failed-response requirement. Overlaps count once; sequence counts sum across rules. Request-ID inclusions override only behavioral exclusion. Shared proxies, authorized tests and insufficient boundary context can affect results; accuracy is unmeasured.',
            'Distributed login probing pools only repeatedly participating sources within configured login/admin paths and two fixed UTC grids. Each source needs POST-UA/platform rotation, POST-follow-up order and peer-shared exact POST UAs; coherent same-UA POST/follow-up spans veto intersecting source/host windows, rather than unrelated later activity. Pool counts are separate from source contributions. This is heuristic campaign evidence, not authentication, login success, intent or ownership; shared offices can cause false positives and stable-emulating bots, sparse sources and partition/grid boundaries can evade detection.',
            'Login browser rotation uses adjacent same-path GET/POST pairs: enough diverse POST browser/platform claims plus an in-pair agent change, or repeated in-pair platform switches in separated visits. Only the original stronger conjunction permits configured IP/month expansion. Only paired requests receive the flag. Configured paths, timestamps, methods, status and recognized browser/platform claims are required. Thresholds are exploratory; neither response status nor the flag establishes login failure, compromise, malicious intent or crawler identity. Shared gateways, interleaved users and authorized automation can qualify.',
            'Low-volume scan rules use observed HEAD/path/404 combinations, configured sensitive-file paths without absence attestations, or public author-query/user-API enumeration plus browser/platform rotation. Thresholds are exploratory and accuracy is unmeasured. They do not infer compromise or malicious intent. Query values and author IDs are not emitted in numeric witnesses; WordPress query probing requires internal query keys together with plugin readme/PHP enumeration and is request-only. Backdoor and protocol probes require coincident explicit path/method/response evidence; their request-only witnesses can include configured nearby entry GET/HEAD requests in the same short lookback window. They never trigger IP/month expansion. Ordinary homepage/favicon visits, robots.txt fetches and rapid successful page walks alone do not qualify.',
            'Service discovery uses service-manifests-v1: at least three independent failed manifest families within a bounded source/vhost/exact-observed-UA window. Only GET/HEAD 404/410 probes qualify; entry pages, ordinary metadata and the source month never inherit this flag. Thresholds are exploratory. Missing or unobserved fields abstain.',
            'Optional disjoint before/after context supplies evidence only. Primary hashes, physical indices, counts and filtered exports exclude context rows. Caller must freeze nonoverlapping contexts and bind their hashes when caching; contextual witness counts can exceed primary-day request counts.',
            'Local tokens, component absence and site-reference periods are operator attestations; no status-code or weak browser signal supplies identity or absence.',
            'No live DNS, network queries, incremental history or blocking. The report exposes the configured comparison; the CLI can explicitly export matching filtered input for a separate native replay. Caller controls retention and publication.',
        ]};
    if (%exclude) { $report->{adjusted_requests}={label=>'requests in this input excluding '.join(', ',sort keys %exclude),original=>$self->{counts}{analyzed},excluded=>$excluded,remaining=>$self->{counts}{analyzed}-$excluded}; }
    if ($self->{details}) {
        $report->{details_warning}='Contains raw request data; keep private and apply your retention policy.';
        $report->{details}=[map {my $r=$_; +{(map {$_=>$r->{$_}} qw(line_index timestamp client user_agent target host actor verification_outcome status request_id method behavior_evidence probing_evidence rapid_scan_evidence distributed_login_evidence distributed_login_diagnostics login_rotation_evidence head_scan_evidence sensitive_scan_evidence wp_enumeration_evidence wp_query_probe_evidence backdoor_probe_evidence protocol_probe_evidence service_discovery_evidence operator_association operator_excluded operator_inferred_excluded field_observability source_format client_source scheme observed_vhost behavior_platform source_key source_month source_month_key)),normalized_target=>$r->{normal},scanner_flagged=>$r->{scanner_flagged}?JSON::PP::true:JSON::PP::false,suspected_automation=>$r->{suspected_automation}?JSON::PP::true:JSON::PP::false,broad_probing_flagged=>$r->{broad_probing_flagged}?JSON::PP::true:JSON::PP::false,probing_flagged=>$r->{probing_flagged}?JSON::PP::true:JSON::PP::false,rapid_scan_flagged=>$r->{rapid_scan_flagged}?JSON::PP::true:JSON::PP::false,distributed_login_flagged=>$r->{distributed_login_flagged}?JSON::PP::true:JSON::PP::false,login_rotation_flagged=>$r->{login_rotation_flagged}?JSON::PP::true:JSON::PP::false,ip_expansion_eligible=>$r->{ip_expansion_eligible},excluded=>$r->{excluded}?JSON::PP::true:JSON::PP::false,behavior_included=>$r->{behavior_included}?JSON::PP::true:JSON::PP::false,(map {($_.'_flagged')=>($r->{$_.'_flagged'}?JSON::PP::true:JSON::PP::false)} @extra_kinds)}} @{$self->{records}}];
    }
    if ($self->{details}) {
        for my $i (0..$#{$self->{records}}) {
            my $r=$self->{records}[$i];
            my @eligible=qw(_broad_eligible _probing_eligible _rapid_eligible _distributed_eligible _rotation_eligible);
            push @eligible,map {'_'.$_.'_eligible'} @extra_kinds;
            $report->{details}[$i]{legacy_behavior_eligible}=(grep {$r->{$_}} @eligible)?JSON::PP::true:JSON::PP::false;
            for my $key (qw(referrer_host referrer_path connection_fields operator_inference_candidate browser_claim_platform)) {
                $report->{details}[$i]{$key}=$r->{$key} if exists($r->{$key});
            }
        }
    }
    $report->{corpus_analysis}={status=>'not_evaluated_without_complete_corpus',
        rules=>[qw(compound_automation scheduled_automation inferred_scanner declared_automation wp_micro_probe metadata_requests)]};
    return $report;
}
sub excluded_line_indices {
    my ($self)=@_; _bad('Classification must finish first') if !$self->{finished};
    return [map {$_->{line_index}} grep {$_->{excluded}} @{$self->{records}}];
}
sub _html_escape { my ($s)=@_; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s =~ s/'/&#39;/g; return $s; }
sub html_report {
    my ($report)=@_;
    my $text=decode('UTF-8',canonical_json($report),FB_CROAK);
    $report=$JSON->decode($text);
    my $html='<!doctype html><html lang="en"><meta charset="utf-8"><title>Traffic classification</title><body><h1>Traffic classification</h1><p>Observed requests; unknown does not mean human. Scanner flags are behavior evidence, separate from actor identity.</p><table><caption>Requests in this input</caption>';
    for my $actor (qw(verified_crawler declared_crawler_or_tool unknown)) { $html.='<tr><th>'._html_escape($actor).'</th><td>'.$report->{actors}{$actor}.'</td></tr>'; }
    $html.='</table><p>Scanner-flagged requests: '.$report->{scanner_flagged_requests}.'. Merged qualifying sequences: '.$report->{merged_scanner_sequences}.'.</p>';
    if (my $b=$report->{behavior}) {
        $html.='<h2>Suspected automation</h2>';
        if ($b->{enabled}) {
            $html.='<p>Requests flagged by any enabled behavioral rule: '.$b->{flagged_requests}.'. Merged qualifying sequences (sum across rules): '.$b->{merged_sequences}.'.</p><p>Broad path probing: '.($b->{broad_flagged_requests}//$b->{flagged_requests}).'; configured endpoint probing: '.($b->{probing_flagged_requests}//0).'; rapid content-path probing: '.($b->{rapid_scan_flagged_requests}//0).'; distributed login probing: '.($b->{distributed_login_flagged_requests}//0).'; login browser rotation: '.($b->{login_rotation_flagged_requests}//0).'; HEAD sweeps: '.($b->{head_scan_flagged_requests}//0).'; sensitive-file probing: '.($b->{sensitive_scan_flagged_requests}//0).'; WordPress enumeration: '.($b->{wp_enumeration_flagged_requests}//0).'; WordPress query probing: '.($b->{wp_query_probe_flagged_requests}//0).'; backdoor path probing: '.($b->{backdoor_probe_flagged_requests}//0).'; protocol endpoint discovery: '.($b->{protocol_probe_flagged_requests}//0).'; overlap (two or more rules): '.($b->{overlap_requests}//0).'.</p><p>Of these requests, '.$b->{actors}{unknown}.' have unknown actor identity. Behavioral flags overlap actor labels and do not prove crawler identity. Exclusions require an explicit selection; inclusion overrides: '.($b->{inclusion_overrides}//0).'.</p>';
        } else { $html.='<p>Behavioral detection is disabled for this report.</p>'; }
    }
    if ($report->{adjusted_requests}) { my $a=$report->{adjusted_requests}; $html.='<p>'._html_escape($a->{label}).': '.$a->{remaining}.' (original '.$a->{original}.', excluded '.$a->{excluded}.').</p>'; }
    $html.='<p>Heuristic thresholds; precision and recall are unknown. This tool changes no AWStats history or access rules.</p><details><summary>Evidence, effective rules and report data</summary><pre>'._html_escape($text).'</pre></details></body></html>';
    return encode('UTF-8',$html);
}
1;
