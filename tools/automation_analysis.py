"""Bounded corpus analysis of Perl-validated requests. No DNS or geolocation.

The defaults are exploratory heuristics, not calibrated bot probabilities.
Evidence is request scoped; this module never creates an IP/month trigger.
"""
import bisect
import collections
import datetime
import hashlib
import ipaddress
import json
import os
import re
import stat

RULES = ('compound_automation', 'scheduled_automation', 'inferred_scanner', 'declared_automation',
         'wp_micro_probe', 'metadata_requests')
AUTOMATION_RULES = tuple(rule for rule in RULES if rule != 'metadata_requests')
VERSION = 'vstats-corpus-automation-v2'
MAX_RECORDS = 500000
MAX_GROUPS = 100000
MAX_REPORT_BYTES = 128 * 1024 * 1024
MAX_CORPUS_BYTES = 768 * 1024 * 1024
REDIRECT_LOG = 'vstats-compound-witness'
REDIRECT_DIRECTORY = 'redirect-witnesses'
REDIRECT_VERSION = 'vstats-redirect-v1'
REDIRECT_LOG_BYTES = 128 * 1024
REDIRECT_LOG_SECONDS = 86400
REDIRECT_AGENT = ('Mozilla/5.0 (iPhone; CPU iPhone OS 13_2_3 like Mac OS X) '
                  'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/13.0.3 Mobile/15E148 Safari/604.1')
REDIRECT_ALIASES = ('apex', 'www')
REDIRECT_PORTS = {'http': 80, 'https': 443}
REDIRECT_REFERRERS = {'-'} | {scheme + ':' + alias for scheme in REDIRECT_PORTS for alias in REDIRECT_ALIASES}
LOGIN_BURST_VARIANT = 'distributed_login_burst_v1'
LOGIN_BURST_DEFAULT_ENABLED = 1
LOGIN_BURST_SECONDS = 120
LOGIN_BURST_MIN_SOURCES = 30
LOGIN_BURST_SINGLETON_PERCENT = 90
LOGIN_BURST_MAX_RESPONSE_BYTES = 999999999999999
ASSET = re.compile(r'\.(?:css|[cm]?js|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|otf|eot|pdf|zip|gz|mp[34]|webm|ogg|wav)$', re.I)
PLATFORMLESS = re.compile(r'^Mozilla/5\.0 AppleWebKit/[0-9.]+ \(KHTML, like Gecko\) Chrome/[0-9.]+ Safari/[0-9.]+$')
SITEMAP = re.compile(r'^/(?:[A-Za-z0-9_-]+/)*(?:sitemap(?:[_-]index)?|[A-Za-z0-9_-]+-sitemap[0-9]*|wp-sitemap-[A-Za-z0-9_-]+)\.xml(?:\.gz)?$')


def identity(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')).hexdigest()


def read_witness_file(path, maximum):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(str(path), flags), 'rb') as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or before.st_mode & 0o022 or before.st_size > maximum):
            raise ValueError('Untrusted or oversized redirect witness input')
        raw = stream.read(before.st_size + 1)
        after = os.stat(str(path), follow_symlinks=False)
        if len(raw) != before.st_size or any(
                getattr(before, key) != getattr(after, key) for key in
                ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')):
            raise ValueError('Redirect witness input changed during snapshot')
    return raw


def _witness_object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError('Duplicate redirect witness field')
    return value


def load_redirect_witnesses(corpus, days, site=None, unavailable_days=()):
    directory = corpus / REDIRECT_DIRECTORY
    if not os.path.lexists(str(directory)):
        return {}
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError('Untrusted redirect witness directory')
    result, sites, records, size = {}, set(), 0, 0
    for path in sorted(directory.iterdir()):
        day = path.stem
        if path.suffix != '.json' or day not in days:
            raise ValueError('Redirect witness has no retained primary day')
        raw = read_witness_file(path, MAX_REPORT_BYTES - size)
        size += len(raw)
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_witness_object)
        if (not isinstance(value, dict) or set(value) !=
                {'version', 'site', 'input_sha256', 'observability_sha256', 'records'} or
                value['version'] != REDIRECT_VERSION or value['input_sha256'] != days[day]['sha256'] or
                not isinstance(value['site'], str) or not re.fullmatch(r'[a-z0-9][a-z0-9.-]{0,252}', value['site']) or
                (site is not None and value['site'] != site) or not isinstance(value['records'], list) or
                not isinstance(value['observability_sha256'], str) or
                not re.fullmatch(r'[0-9a-f]{64}', value['observability_sha256'])):
            raise ValueError('Redirect witness does not bind to its input')
        day_available = day not in unavailable_days
        if day_available:
            expected_metadata = days[day].get('observability_sha256')
            if expected_metadata is None:
                metadata = read_witness_file(corpus / (day + '.observability.json'), 32 * 1024 * 1024)
                expected_metadata = hashlib.sha256(metadata).hexdigest()
            if value['observability_sha256'] != expected_metadata:
                raise ValueError('Redirect witness does not bind to its source metadata')
        records += len(value['records'])
        if records > MAX_RECORDS:
            raise ValueError('Redirect witness record limit exceeded')
        indexed, joined = {}, set()
        for item in value['records']:
            if not isinstance(item, list) or len(item) != 6 or any(type(x) is not int for x in item[:5]):
                raise ValueError('Invalid redirect witness record')
            key, proof = tuple(item[:5]), item[5]
            stamp, local, remote, keepalive, status = key
            if (not 0 <= stamp < 253402300800 or
                    datetime.datetime.utcfromtimestamp(stamp).date().isoformat() != day or
                    local not in REDIRECT_PORTS.values() or not 1 <= remote <= 65535 or
                    not 0 <= keepalive <= 1000000 or status not in (200, 301) or key in indexed):
                raise ValueError('Ambiguous or invalid redirect witness key')
            if proof is not None:
                if (not isinstance(proof, list) or len(proof) != 3 or
                        not all(isinstance(part, str) for part in proof) or
                        not re.fullmatch(r'[0-9a-f]{64}', proof[0]) or proof[0] in joined or
                        proof[1] not in REDIRECT_ALIASES or proof[2] not in REDIRECT_REFERRERS):
                    raise ValueError('Invalid joined redirect witness')
                joined.add(proof[0])
            indexed[key] = proof
        sites.add(value['site'])
        if day_available:
            result[day] = (value['site'], raw, indexed)
    if len(sites) > 1:
        raise ValueError('Inconsistent redirect witness site')
    return result


def canonical_ip(value):
    try:
        ip = ipaddress.ip_address(value)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return str(ip)
    except (ValueError, TypeError):
        return None


def family(path):
    if re.match(r'^/(?:index\.php/)?wp-json(?:/|$)', path) or path.startswith('/api/'):
        return 'api'
    if path.endswith('/feed/') or path in ('/feed', '/feed/', '/xmlrpc.php'):
        return 'feed'
    if re.search(r'\.(?:woff2?|ttf|otf|eot)$', path, re.I):
        return 'font'
    return None


def metadata_family(path):
    if path == '/robots.txt':
        return 'robots'
    if path in ('/sitemap.xml', '/sitemap_index.xml', '/wp-sitemap.xml'):
        return 'sitemap'
    if path in ('/security.txt', '/.well-known/security.txt'):
        return 'security'
    return None


def cycle(timestamp):
    # UTC weeks start on Monday. This definition is independent of locale/DST.
    return (timestamp - 4 * 86400) // 604800


def phase(timestamp):
    return datetime.datetime.utcfromtimestamp(timestamp).weekday()


def _bare_host(value):
    value = (value or '').lower().rstrip('.')
    return value[4:] if value.startswith('www.') else value


CONTINUITY_SECONDS = 1800


def _continuity(rows):
    """Only observed positive navigation/asset edges supply a veto."""
    pages = {}
    for row in rows:
        row['_continuous'] = False
    for row in rows:
        previous = pages.get(row.get('referrer_path'))
        if (previous and row['timestamp'] - previous['timestamp'] <= CONTINUITY_SECONDS and
                row['field_observability'].get('referrer') == 'value' and
                _bare_host(row.get('referrer_host')) == _bare_host(row['_host']) and
                row['status'] in (200, 206, 304)):
            previous['_continuous'] = row['_continuous'] = True
        if row['method'] == 'GET' and row['status'] == 200 and not ASSET.search(row['normalized_target']):
            pages[row['normalized_target']] = row
    times = [row['timestamp'] for row in rows]
    prefix = [0]
    for row in rows:
        prefix.append(prefix[-1] + int(row['_continuous']))

    def veto(start, end):
        lo, hi = bisect.bisect_left(times, start), bisect.bisect_right(times, end)
        return prefix[hi] != prefix[lo]
    return times, veto


_RedirectHop = collections.namedtuple('_RedirectHop', 'row origins referrers witnessed')


def _redirect_hop(row, source, site, evidence):
    fields = row['field_observability']
    aliases = {'apex': site, 'www': 'www.' + site}
    if (not row['_client'] or row['method'] != 'GET' or source.get('target') != '/' or
            row['user_agent'] != REDIRECT_AGENT or fields.get('user_agent') != 'value' or
            row['source_format'] != 'combined' or row['client_source'] != 'socket_peer' or
            (row['_host'] and row['_host'] not in aliases.values())):
        return None
    scheme = source.get('scheme')
    observed = fields.get('referrer')
    if evidence:
        key, alias, referrer = evidence
        counters = source.get('connection_fields') or {}
        request = (row['timestamp'], REDIRECT_PORTS.get(scheme), counters.get('remote_port'),
                   counters.get('keepalive'), row['status'])
        if key == request:
            origin = (scheme + ':' + alias,)
            if scheme == 'http' and row['status'] == 301 and referrer == '-' and observed in ('absent', 'unobserved'):
                return _RedirectHop(row, origin, (), True)
            if scheme == 'https' and row['_host'] and observed == 'value' and referrer != '-':
                return _RedirectHop(row, origin, (referrer,), True)

    # Unwitnessed hops can only veto an episode.
    schemes = (scheme,) if scheme in REDIRECT_PORTS else REDIRECT_PORTS
    origins = tuple(s + ':' + a for s in schemes for a in aliases)
    host, path = (row['referrer_host'], row['referrer_path']) if observed == 'value' else (None, None)
    referrers = tuple(s + ':' + a for s in REDIRECT_PORTS for a in aliases
                      if observed != 'absent' and path in (None, '/') and host in (None, aliases[a]))
    return _RedirectHop(row, origins, referrers, False)


def _redirect_matches(streams, window, groups, unavailable):
    margin = CONTINUITY_SECONDS + 5
    for stream in streams:
        buckets = collections.defaultdict(list)
        for hop in sorted(stream, key=lambda x: (x.row['timestamp'], x.row['_key'])):
            for origin in hop.origins:
                buckets['origin', origin].append(hop)
            for referrer in hop.referrers:
                buckets['referrer', referrer].append(hop)
        index = {key: ([hop.row['timestamp'] for hop in hops], hops) for key, hops in buckets.items()}

        def only(kind, url, earliest, latest):
            times, hops = index.get((kind, url), ((), ()))
            lo = bisect.bisect_left(times, earliest)
            hi = bisect.bisect_right(times, latest)
            return hops[lo] if hi - lo == 1 else None

        for first in stream:
            if not first.witnessed or not first.origins[0].startswith('http:'):
                continue
            start = first.row['timestamp']
            alias = first.origins[0].split(':')[1]
            other = 'www' if alias == 'apex' else 'apex'
            chain = [first]
            for target in ('https:' + alias, 'https:' + other):
                current = chain[-1]
                origin = current.origins[0]
                successor = only('referrer', origin, current.row['timestamp'], start + window)
                if not successor or not successor.witnessed or successor.origins[0] != target:
                    break
                stamp = successor.row['timestamp']
                if only('origin', origin, stamp - window, stamp) is not current:
                    break
                chain.append(successor)
                if successor.row['status'] == 200:
                    break
            rows = [hop.row for hop in chain]
            if rows[-1]['status'] != 200:
                continue
            end = rows[-1]['timestamp']
            if (start - margin) // 86400 in unavailable or (end + margin) // 86400 in unavailable:
                continue
            continuity = [groups.get((row['_client'], row['_host'], row['user_agent'])) for row in rows]
            if any(group and group[1](start - 5, end + 5) for group in continuity):
                continue
            proof = {'from': start, 'until': end, 'requests': len(rows), 'distinct': len(rows),
                     'classes': ['browser claim with contradictory capabilities', 'redirect-linked referrer']}
            for row in rows[1:]:
                yield row, proof


def login_burst_enabled(config):
    rule = config['distributed_login']
    return bool(rule['enabled'] and rule.get('burst_enabled', LOGIN_BURST_DEFAULT_ENABLED))


_LoginPost = collections.namedtuple(
    '_LoginPost', 'day line_index request_id stamp agent platform body_bytes strong')


class LoginBursts:
    """Extra request-only evidence for the existing distributed-login filter."""

    def __init__(self, config):
        rule = config['distributed_login']
        self.login_paths = set(rule['login_paths'])
        self.navigation_paths = self.login_paths | set(rule['admin_paths'])
        self.thresholds = {
            'sources': max(LOGIN_BURST_MIN_SOURCES, rule['min_sources'],
                           rule['min_requests'], rule['min_post_requests']),
            'user_agents': rule['distinct_user_agents'],
            'platforms': rule['distinct_platforms'],
            'singleton_percent': LOGIN_BURST_SINGLETON_PERCENT,
        }
        self.group_cap = min(MAX_GROUPS, config['limits']['groups'])
        self.campaign_cap = config['limits']['groups']
        self.days = {}
        self.windows = collections.defaultdict(lambda: collections.defaultdict(list))
        self.navigation = collections.defaultdict(list)
        self.legacy_campaigns = set()
        self.record_count = 0
        self.source_windows = 0
        self.over_capacity = False

    def _exhaust(self):
        self.over_capacity = True
        self.windows.clear()
        self.navigation.clear()
        self.legacy_campaigns.clear()

    def add_day(self, day, records, body_sizes, complete):
        if self.over_capacity:
            return
        self.record_count += len(records)
        if self.record_count > MAX_RECORDS:
            self._exhaust()
            return
        self.days[day] = complete
        for record in records:
            if record['distributed_login_flagged']:
                proof = record['distributed_login_evidence']
                self.legacy_campaigns.add((record['source_month'], proof['campaign_id'], record['source_key']))
                if len(self.legacy_campaigns) > self.campaign_cap:
                    self._exhaust()
                    return
            if not record.get('source_key') or not record.get('observed_vhost'):
                continue
            if record.get('source_format') != 'combined' or record.get('client_source') not in ('socket_peer', 'trusted_proxy'):
                continue
            host = record['observed_vhost']
            source = record['source_key']
            target = record.get('normalized_target')
            stamp = record['timestamp']
            fields = record.get('field_observability') or {}
            agent = record.get('user_agent') if fields.get('user_agent') == 'value' else None
            if complete and record['method'] == 'GET' and agent and record['status'] in (200, 206, 304):
                referrer = record.get('referrer_path')
                if target in self.navigation_paths:
                    self.navigation[(host, source, agent, None)].append(stamp)
                elif (fields.get('referrer') == 'value' and referrer in self.login_paths and
                      record.get('referrer_host') in (host, host + '.')):
                    self.navigation[(host, source, agent, referrer)].append(stamp)
                if len(self.navigation) > self.group_cap:
                    self._exhaust()
                    return
            elif record['method'] == 'POST' and target in self.login_paths:
                post = _LoginPost(day, record['line_index'], record['request_id'], stamp, agent,
                                  record.get('browser_claim_platform'), body_sizes.get(record['line_index']),
                                  record['distributed_login_flagged'])
                for offset in (0, LOGIN_BURST_SECONDS // 2):
                    start = stamp - (stamp - offset) % LOGIN_BURST_SECONDS
                    window = self.windows[(start, host, target)]
                    if source not in window:
                        self.source_windows += 1
                        if self.source_windows > self.group_cap:
                            self._exhaust()
                            return
                    window[source].append(post)

    def _has_navigation(self, host, source, target, post):
        if not post.agent:
            return False
        for path in (None, target):
            times = self.navigation.get((host, source, post.agent, path), ())
            start = bisect.bisect_left(times, post.stamp - LOGIN_BURST_SECONDS)
            if start < len(times) and times[start] <= post.stamp + LOGIN_BURST_SECONDS:
                return True
        return False

    def _partitions(self, host, target, sources):
        remaining = {source: posts for source, posts in sources.items()
                     if not any(self._has_navigation(host, source, target, post) for post in posts)}
        singletons = {source: posts[0] for source, posts in remaining.items() if len(posts) == 1}
        if (len(singletons) < self.thresholds['sources'] or
                100 * len(singletons) < LOGIN_BURST_SINGLETON_PERCENT * len(remaining)):
            return
        partitions = collections.defaultdict(dict)
        for source, post in singletons.items():
            if post.agent and post.platform and post.body_bytes:
                partitions[post.body_bytes][source] = post
        for body_bytes, members in sorted(partitions.items()):
            agents = collections.Counter(post.agent for post in members.values())
            platforms = {post.platform for post in members.values()}
            shared = sum(count > 1 for count in agents.values())
            if (len(members) >= self.thresholds['sources'] and len(agents) >= self.thresholds['user_agents'] and
                    len(platforms) >= self.thresholds['platforms'] and shared):
                yield members, {
                    'variant': LOGIN_BURST_VARIANT, 'response_body_bytes': body_bytes,
                    'considered_sources': len(remaining), 'singleton_sources': len(singletons),
                    'distinct_sources': len(members), 'distinct_user_agents': len(agents),
                    'distinct_platforms': len(platforms), 'shared_user_agents': shared,
                }

    def finish(self):
        status = {'variant': LOGIN_BURST_VARIANT, 'status': 'evaluated', 'unavailable_windows': 0,
                  'unavailable_partitions': len(self.days) - sum(self.days.values())}
        matches = {}
        if self.over_capacity:
            status['status'] = 'unavailable_capacity'
            return matches, status
        for times in self.navigation.values():
            times.sort()
        campaigns = set()
        for (start, host, target), sources in sorted(self.windows.items()):
            first = datetime.datetime.utcfromtimestamp(max(0, start - LOGIN_BURST_SECONDS)).date().isoformat()
            last = datetime.datetime.utcfromtimestamp(start + 2 * LOGIN_BURST_SECONDS - 1).date().isoformat()
            if not (self.days.get(first) and self.days.get(last)):
                status['unavailable_windows'] += 1
                continue
            if len(sources) < self.thresholds['sources']:
                continue
            for members, proof in self._partitions(host, target, sources):
                posts = list(members.values())
                proof.update(
                    grid_start=start, thresholds=self.thresholds,
                    **{'from': min(post.stamp for post in posts), 'until': max(post.stamp for post in posts)}
                )
                proof['campaign_id'] = identity([LOGIN_BURST_VARIANT, host, target, start, proof,
                                                  sorted(post.request_id for post in posts)])
                for source, post in members.items():
                    member = (post.day, post.line_index)
                    if post.strong or member in matches:
                        continue
                    campaigns.add((post.day[:7], proof['campaign_id'], source))
                    if len(campaigns) + len(self.legacy_campaigns) > self.campaign_cap:
                        status['status'] = 'unavailable_capacity'
                        return {}, status
                    matches[member] = dict(proof, member_request_id=post.request_id)
        if status['unavailable_windows'] or status['unavailable_partitions']:
            status['status'] = 'partial_context' if matches else 'unavailable_context'
        return matches, status


def prepare(report_paths, config, valid_days, redirect_witnesses=None, unavailable_days=()):
    """Learn once from disjoint primary details, never duplicated day halos.

    Resource maxima bound this optional layer. On overflow the caller retains
    legacy classifications and clearly records this layer as unavailable.
    """
    result = {'version': VERSION, 'matches': {}, 'aggressive': {}, 'eligible_keys': set(), 'context_sha256': None,
              'status': 'evaluated', 'signatures': [], 'rule_counts': {k: 0 for k in RULES}}
    if not any(config[k]['enabled'] for k in RULES):
        result['status'] = 'disabled'
        result['context_sha256'] = identity({'version': VERSION, 'status': 'disabled'})
        return result
    features, bindings, quoted = [], [], collections.defaultdict(lambda: [0, 0, set()])
    ca = config['compound_automation']
    redirect_streams, redirect_bindings = collections.defaultdict(list), []
    redirect_site = next(iter(redirect_witnesses.values()))[0] if ca['enabled'] and redirect_witnesses else None
    metadata = config['metadata_requests']
    metadata_paths = set(metadata['paths'])
    byte_count, record_count = 0, 0
    keep = ('client', 'user_agent', 'field_observability', 'normalized_target', 'method', 'status',
            'timestamp', 'source_format', 'observed_vhost', 'host', 'source_month', 'client_source',
            'request_id', 'line_index', 'referrer_host', 'referrer_path', 'operator_inference_candidate',
            'browser_claim_platform')
    for path in report_paths:
        if path.stat().st_size > MAX_REPORT_BYTES or byte_count + path.stat().st_size > MAX_CORPUS_BYTES:
            result.update(status='unavailable_capacity', context_sha256=identity({'version': VERSION, 'capacity': True}))
            result['matches'] = {}
            return result
        raw = path.read_bytes()
        byte_count += len(raw)
        if len(raw) > MAX_REPORT_BYTES or byte_count > MAX_CORPUS_BYTES:
            result.update(status='unavailable_capacity', context_sha256=identity({'version': VERSION, 'capacity': True}))
            result['matches'] = {}
            return result
        report = json.loads(raw.decode('utf-8'))
        bindings.append((path.stem, report['input_sha256'], report.get('observability_sha256'),
                         report.get('operator_evidence', {}).get('sha256')))
        witness = redirect_witnesses.get(path.stem) if redirect_site else None
        by_request = {}
        if witness:
            _, witness_raw, records = witness
            by_request = {proof[0]: (key, proof[1], proof[2]) for key, proof in records.items() if proof}
        witness_used = False
        for source in report['details']:
            record_count += 1
            if record_count > MAX_RECORDS:
                result.update(status='unavailable_capacity', context_sha256=identity({'version': VERSION, 'capacity': True}))
                result['matches'] = {}
                return result
            row = {k: source.get(k) for k in keep}
            row['_key'] = (path.stem, row['line_index'])
            target = row['normalized_target']
            if (metadata['enabled'] and row['method'] in ('GET', 'HEAD') and target and
                    (target in metadata_paths or (metadata['sitemap_patterns'] and SITEMAP.fullmatch(target)))):
                result['matches'][row['_key']] = {'metadata_requests': {
                    'rule_id': 'metadata_requests_v1', 'kind': 'robots' if target == '/robots.txt' else 'sitemap_or_configured_metadata',
                    'label': 'Metadata request excluded by report policy; crawler identity not inferred'}}
            row['_host'] = row['observed_vhost'] or row['host']
            row['_client'] = canonical_ip(row['client'])
            row['field_observability'] = row['field_observability'] or {}
            if redirect_site:
                hop = _redirect_hop(row, source, redirect_site, by_request.get(row['request_id']))
                if hop:
                    redirect_streams[row['_client']].append(hop)
                    witness_used |= hop.witnessed
            ua = row['user_agent']
            if row['field_observability'].get('user_agent') == 'value' and ua:
                slot = quoted[(path.stem, row['source_format'])]
                is_quote = ua.startswith('"') and ua.endswith('"')
                slot[int(is_quote)] += 1
                if not is_quote and row['_client'] is not None:
                    slot[2].add(row['_client'])
            if (row['_host'] and row['_client'] and row['normalized_target'] and
                    row['client_source'] in ('socket_peer', 'trusted_proxy') and
                    row['method'] and row['status'] and
                    row['field_observability'].get('user_agent') in ('value', 'absent')):
                features.append(row)
        if witness_used:
            redirect_bindings.append((path.stem, hashlib.sha256(witness_raw).hexdigest()))
    context = {'version': VERSION, 'config': {k: config[k] for k in RULES},
               'primary_inputs': bindings, 'valid_days': sorted(valid_days)}
    if redirect_bindings:
        context['redirect_witnesses'] = redirect_bindings
        if unavailable_days:
            context['unavailable'] = sorted(unavailable_days)
    result['context_sha256'] = identity(context)
    for proofs in result['matches'].values():
        proofs['metadata_requests']['corpus_sha256'] = result['context_sha256']
    groups = collections.defaultdict(list)
    for row in features:
        groups[(row['_client'], row['_host'], row['user_agent'])].append(row)
    if len(groups) > MAX_GROUPS:
        result['status'] = 'unavailable_capacity'
        result['matches'] = {}
        return result
    result['eligible_keys'] = {row['_key'] for row in features}

    def mark(row, rule, proof):
        selected = result['matches'].setdefault(row['_key'], {})
        selected.setdefault(rule, dict(proof, rule_id=rule + '_v1', corpus_sha256=result['context_sha256']))

    group_info = {}
    for key, rows in groups.items():
        rows.sort(key=lambda r: (r['timestamp'], r['_key']))
        times, veto = _continuity(rows)
        group_info[key] = (times, veto)
        if not ca['enabled']:
            continue
        ua = key[2] or ''
        anomalous = ua.startswith('"') and ua.endswith('"')
        for mode in ('content', 'metadata'):
            if (mode == 'content' and not anomalous) or (mode == 'metadata' and key[2] is not None):
                continue
            candidates = []
            for row in rows:
                if mode == 'content':
                    controls, qcount, source_set = quoted[(row['_key'][0], row['source_format'])]
                    rare = (controls >= ca['quote_min_controls'] and len(source_set) >= ca['quote_min_sources'] and
                            100 * qcount <= ca['quote_max_percent'] * (controls + qcount))
                    if not (rare and row['method'] == 'GET' and row['status'] == 200 and
                            not ASSET.search(row['normalized_target'])):
                        continue
                    value = row['normalized_target']
                else:
                    value = metadata_family(row['normalized_target'])
                    if not value or row['method'] not in ('GET', 'HEAD'):
                        continue
                candidates.append((row, value))
            left, assigned, counts = 0, -1, collections.Counter()
            for right, (row, value) in enumerate(candidates):
                counts[value] += 1
                while row['timestamp'] - candidates[left][0]['timestamp'] > ca['window_seconds']:
                    old = candidates[left][1]
                    counts[old] -= 1
                    if not counts[old]:
                        del counts[old]
                    left += 1
                required = ca['distinct_pages'] if mode == 'content' else ca['metadata_families']
                start, end = candidates[left][0]['timestamp'], row['timestamp']
                if len(counts) < required or veto(start - 5, end + 5):
                    continue
                proof = {'from': start, 'until': end, 'requests': right - left + 1,
                         'distinct': len(counts), 'classes': ['malformed_claim' if mode == 'content' else 'observed_empty_claim',
                                                            'content_burst' if mode == 'content' else 'metadata_pattern']}
                for j in range(max(left, assigned + 1), right + 1):
                    mark(candidates[j][0], 'compound_automation', proof)
                assigned = right

    if redirect_bindings:
        epoch = datetime.datetime(1970, 1, 1)
        unavailable = {(datetime.datetime.strptime(day, '%Y-%m-%d') - epoch).days for day in unavailable_days}
        for row, proof in _redirect_matches(redirect_streams.values(), ca['window_seconds'], group_info, unavailable):
            mark(row, 'compound_automation', proof)

    # Whole-UTC-week path/weekday signatures. Hold out the request's own cycle;
    # a cohort UA alone never labels a homepage or an entire source address.
    sa = config['scheduled_automation']
    if sa['enabled']:
        weeks = collections.defaultdict(dict)
        for row in features:
            if row['user_agent'] and row['method'] in ('GET', 'HEAD') and family(row['normalized_target']):
                key = (row['_host'], row['user_agent'])
                weeks[key].setdefault(cycle(row['timestamp']), []).append(row)
        for key, week_rows in weeks.items():
            signatures = collections.defaultdict(list)
            for week, rows in week_rows.items():
                monday = 4 * 86400 + week * 604800
                dates = {datetime.datetime.utcfromtimestamp(monday + i * 86400).strftime('%Y-%m-%d') for i in range(7)}
                if not dates <= valid_days:
                    continue
                shape = tuple(sorted({(phase(r['timestamp']), r['normalized_target']) for r in rows}))
                if not sa['min_phase_paths'] <= len(shape) <= 64:
                    continue
                if len({family(path) for _, path in shape}) < sa['min_families']:
                    continue
                if len({r['_client'] for r in rows}) < sa['min_sources']:
                    continue
                signatures[shape].append(week)
            for shape, supporting in signatures.items():
                if len(supporting) < sa['min_cycles']:
                    continue
                witnesses = [r for rows in week_rows.values() for r in rows
                             if (phase(r['timestamp']), r['normalized_target']) in shape]
                if (not witnesses or 100 * sum(r['_continuous'] for r in witnesses) >
                        sa['max_continuity_percent'] * len(witnesses)):
                    continue
                signature = identity({'vhost': key[0], 'agent_sha256': identity(key[1]), 'phase_paths': shape})
                result['signatures'].append({'signature_sha256': signature, 'cycles': len(supporting),
                                              'phase_paths': len(shape), 'families': len({family(p) for _, p in shape})})
                # L2 is explicitly a comparison, never a default classification.
                # Shared UA + calendar phase can falsely pool unrelated people.
                if sa['aggressive_comparison']:
                    clocks = collections.defaultdict(list)
                    for w in witnesses:
                        clocks[phase(w['timestamp'])].append(w['timestamp'] % 86400)
                    for gkey, own in groups.items():
                        if gkey[1:] != key:
                            continue
                        _, veto = group_info[gkey]
                        for entry in own:
                            times_of_day = clocks.get(phase(entry['timestamp']))
                            if (not times_of_day or entry['normalized_target'] not in ('/', '/index.php') or
                                    entry['method'] not in ('GET', 'HEAD') or entry['status'] not in (200, 301, 302, 307, 308)):
                                continue
                            clock = entry['timestamp'] % 86400
                            if not min(times_of_day) - sa['entry_seconds'] <= clock <= max(times_of_day) + sa['entry_seconds']:
                                continue
                            if veto(entry['timestamp'] - sa['entry_seconds'], entry['timestamp'] + sa['entry_seconds']):
                                continue
                            result['aggressive'][entry['_key']] = {'rule_id': 'aggressive_cohort_comparison_v1',
                                'signature_sha256': signature, 'corpus_sha256': result['context_sha256'],
                                'label': 'Aggressive candidate: shared claim/phase can include unrelated users; default retained'}
                for row in witnesses:
                    other_cycles = [w for w in supporting if w != cycle(row['timestamp'])]
                    if len(other_cycles) < sa['min_cycles']:
                        continue
                    gkey = (row['_client'], row['_host'], row['user_agent'])
                    times, veto = group_info[gkey]
                    if veto(row['timestamp'] - sa['entry_seconds'], row['timestamp'] + sa['entry_seconds']):
                        continue
                    proof = {'from': row['timestamp'], 'until': row['timestamp'], 'cycles': len(other_cycles),
                             'phase_paths': len(shape), 'families': len({family(p) for _, p in shape}),
                             'signature_sha256': signature, 'linked_entry': False}
                    mark(row, 'scheduled_automation', proof)
                    own = groups[gkey]
                    lo = bisect.bisect_left(times, row['timestamp'] - sa['entry_seconds'])
                    hi = bisect.bisect_right(times, row['timestamp'] + sa['entry_seconds'])
                    for entry in own[lo:hi]:
                        if (cycle(entry['timestamp']) == cycle(row['timestamp']) and entry['method'] in ('GET', 'HEAD') and
                                entry['status'] in (200, 301, 302, 307, 308) and
                                entry['normalized_target'] in ('/', '/index.php')):
                            linked = dict(proof, linked_entry=True)
                            linked.update({'from': min(entry['timestamp'], row['timestamp']),
                                           'until': max(entry['timestamp'], row['timestamp'])})
                            mark(entry, 'scheduled_automation', linked)

    # Small, corroborated WordPress probe episodes. Only the observed burst is
    # flagged; neither unrelated paths nor an IP/month inherit the verdict.
    mp = config['wp_micro_probe']
    if mp['enabled']:
        login, posts, api, entries = (set(mp[k]) for k in ('login_paths', 'post_paths', 'api_paths', 'entry_paths'))
        micro_groups = collections.defaultdict(list)
        continuous_times = collections.defaultdict(list)
        for row in features:
            if row.get('_continuous'):
                continuous_times[(row['_client'], row['_host'])].append(row['timestamp'])
            if (row['field_observability'].get('user_agent') != 'value' or not row['user_agent'] or
                    row['browser_claim_platform'] not in ('ios', 'android', 'windows', 'mac', 'linux')):
                continue
            path, method, status = row['normalized_target'], row['method'], row['status']
            roles = {'login': path in login and method in ('GET', 'HEAD'),
                     'post': path in posts and method == 'POST' and 400 <= status <= 599,
                     'entry': path in entries and method in ('GET', 'HEAD')}
            if not any(roles.values()):
                continue
            row['_micro'] = roles
            micro_groups[(row['_client'], row['_host'])].append(row)
        for group, rows in micro_groups.items():
            rows.sort(key=lambda r: (r['timestamp'], r['_key']))
            continuity = sorted(continuous_times[group])
            counters = {k: collections.Counter() for k in ('login_paths', 'head_paths', 'login_ua', 'login_platform',
                        'post_paths', 'post_ua', 'post_platform', 'get', 'post', 'api')}
            left, assigned = 0, {'login': -1, 'post': -1}
            def adjust(row, delta):
                roles, path = row['_micro'], row['normalized_target']
                values = []
                if roles['login']:
                    values += [('login_paths', path), ('login_ua', row['user_agent']),
                               ('login_platform', row['browser_claim_platform'])]
                    values += [('head_paths', path)] if row['method'] == 'HEAD' else [('get', 'count')]
                if roles['post']:
                    values += [('post_paths', path), ('post_ua', row['user_agent']),
                               ('post_platform', row['browser_claim_platform']), ('post', 'count')]
                    if path in api:
                        values.append(('api', 'count'))
                for key, value in values:
                    counters[key][value] += delta
                    if not counters[key][value]:
                        del counters[key][value]
            for right, row in enumerate(rows):
                adjust(row, 1)
                while row['timestamp'] - rows[left]['timestamp'] > mp['window_seconds']:
                    adjust(rows[left], -1); left += 1
                login_ok = (row['_micro']['login'] and len(counters['login_paths']) >= mp['login_distinct_paths'] and
                            len(counters['head_paths']) >= mp['login_head_paths'] and counters['get']['count'] >= mp['login_get_requests'])
                post_ok = (row['_micro']['post'] and counters['post']['count'] >= mp['post_requests'] and
                           len(counters['post_paths']) >= mp['post_distinct_paths'] and counters['api']['count'] > 0)
                for branch, qualifies in (('login', login_ok), ('post', post_ok)):
                    if (not qualifies or len(counters[branch + '_ua']) < mp['distinct_user_agents'] or
                            len(counters[branch + '_platform']) < mp['distinct_platforms']):
                        continue
                    start, end = rows[left]['timestamp'], row['timestamp']
                    # Observed page/asset edges were established within an exact
                    # UA. Any such edge in this address/site window vetoes the
                    # episode conservatively, including a busy shared gateway.
                    claims = counters[branch + '_ua']
                    if bisect.bisect_right(continuity, end) != bisect.bisect_left(continuity, start):
                        continue
                    proof = {'from': start, 'until': end, 'branch': branch, 'requests': right - left + 1,
                             'distinct_user_agents': len(claims), 'distinct_platforms': len(counters[branch + '_platform']),
                             'distinct_paths': len(counters[branch + '_paths']),
                             'head_paths': len(counters['head_paths']), 'get_requests': counters['get']['count'],
                             'failed_post_requests': counters['post']['count'], 'api_requests': counters['api']['count']}
                    for index in range(max(left, assigned[branch] + 1), right + 1):
                        item = rows[index]
                        if item['_micro'][branch] or (branch == 'post' and item['_micro']['entry']):
                            mark(item, 'wp_micro_probe', proof)
                    assigned[branch] = right

    isc = config['inferred_scanner']
    fingerprints = collections.defaultdict(set)
    if isc['enabled']:
        for row in features:
            proof = row.get('operator_inference_candidate') or {}
            if (proof.get('valid') == 1 and row['user_agent'] and PLATFORMLESS.fullmatch(row['user_agent']) and
                    abs(row['timestamp'] - proof['lookup_at']) <= isc['window_days'] * 86400):
                fingerprints[row['user_agent']].add(row['_client'])
        for row in features:
            proof = row.get('operator_inference_candidate') or {}
            ua = row['user_agent']
            if (row['source_month'] in isc['months'] and ua and len(fingerprints.get(ua, ())) >= isc['min_sources'] and
                    proof.get('valid') == 1 and abs(row['timestamp'] - proof['lookup_at']) <= isc['window_days'] * 86400):
                _, veto = group_info[(row['_client'], row['_host'], ua)]
                if veto(row['timestamp'] - 1800, row['timestamp'] + 1800):
                    continue
                mark(row, 'inferred_scanner', {'lookup_at': proof['lookup_at'], 'window_days': isc['window_days'],
                    'request_delta_seconds': row['timestamp'] - proof['lookup_at'], 'fingerprint_sources': len(fingerprints[ua]),
                    'fingerprint_sha256': identity(ua), 'dns_evidence_sha256': proof['evidence_sha256'],
                    'label': 'Inferred operator association; not verified historical identity or current membership'})
    dc = config['declared_automation']
    if dc['enabled']:
        for row in features:
            ua = row['user_agent'] or ''
            for token in dc['tokens']:
                if re.search(r'(?:^|[^A-Za-z0-9])' + re.escape(token) + r'(?=[\s/;)]|$)', ua, re.I):
                    mark(row, 'declared_automation', {'token': token, 'label': 'Declared automation (unverified)'})
                    break
    for values in result['matches'].values():
        for rule in values:
            result['rule_counts'][rule] += 1
    return result


def apply_report(report, day, analysis, config, login_bursts=None):
    """Add corpus evidence without changing actors or legacy expansion rights."""
    report['corpus_analysis'] = {k: analysis[k] for k in ('version', 'status', 'context_sha256', 'signatures')}
    old_counts = {rule: 0 for rule in RULES}
    included_ids = set(config['behavior_include'])
    burst_matches, burst_status = login_bursts if login_bursts is not None else ({}, None)
    burst_count = 0
    report['behavior']['legacy_eligible_requests'] = report['behavior'].get('eligible_requests', 0)
    report['behavior']['corpus_eligible_requests'] = sum((day, r['line_index']) in analysis['eligible_keys'] for r in report['details'])
    if all('legacy_behavior_eligible' in r for r in report['details']):
        report['behavior']['eligible_requests'] = sum(bool(r['legacy_behavior_eligible']) or
            (day, r['line_index']) in analysis['eligible_keys'] for r in report['details'])
    for record in report['details']:
        aggressive = analysis['aggressive'].get((day, record['line_index']))
        if aggressive:
            record['aggressive_cohort_candidate'] = aggressive
        proofs = analysis['matches'].get((day, record['line_index']), {})
        old = bool(record['suspected_automation'])
        for rule in RULES:
            record[rule + '_flagged'] = rule in proofs
            if rule in proofs:
                record[rule + '_evidence'] = proofs[rule]
                old_counts[rule] += 1
        burst = burst_matches.get((day, record['line_index'])) if not record.get('distributed_login_flagged') else None
        if not proofs and not burst:
            continue
        automation_proofs = {rule: proof for rule, proof in proofs.items() if rule in AUTOMATION_RULES}
        legacy_flags = sum(bool(record.get(key)) for key in (
            'broad_probing_flagged', 'probing_flagged', 'rapid_scan_flagged', 'distributed_login_flagged',
            'login_rotation_flagged', 'head_scan_flagged', 'sensitive_scan_flagged', 'wp_enumeration_flagged',
            'wp_query_probe_flagged', 'backdoor_probe_flagged', 'protocol_probe_flagged', 'service_discovery_flagged'))
        if burst:
            record['distributed_login_flagged'] = True
            record['distributed_login_evidence'] = burst
            burst_count += 1
        new_flags = len(automation_proofs) + int(bool(burst))
        if new_flags:
            record['suspected_automation'] = True
        if new_flags and not old:
            report['behavior']['flagged_requests'] += 1
            report['behavior']['actors'][record['actor']] += 1
        if legacy_flags < 2 and legacy_flags + new_flags >= 2:
            report['behavior']['overlap_requests'] += 1
        if record['request_id'] in included_ids:
            if not record['behavior_included']:
                report['behavior']['inclusion_overrides'] = report['behavior'].get('inclusion_overrides', 0) + 1
            record['behavior_included'] = True
        elif config['exclude']:
            record['excluded'] = True
    for rule, count in old_counts.items():
        report['behavior'][rule + '_flagged_requests'] = count
        report['behavior'][rule + '_rule'] = {'enabled': bool(config[rule]['enabled']),
            'rule_id': rule + '_v1', 'flagged_requests': count, 'evaluation_status': analysis['status']}
    if burst_status is not None:
        report['behavior']['distributed_login_flagged_requests'] += burst_count
        report['behavior']['distributed_login_rule']['burst'] = dict(burst_status, flagged_requests=burst_count)
    report['behavior']['enabled'] = bool(report['behavior']['enabled'] or any(config[k]['enabled'] for k in AUTOMATION_RULES))
    report['behavior']['rule_id'] = 'behavior_union_v10'
    report['behavior']['flagged_source_groups'] = len({(r.get('source_key'), r.get('host'))
        for r in report['details'] if r['suspected_automation']})
    report['adjusted_requests']['excluded'] = sum(bool(r['excluded']) for r in report['details'])
    report['adjusted_requests']['remaining'] = report['counts']['analyzed'] - report['adjusted_requests']['excluded']
    return report
