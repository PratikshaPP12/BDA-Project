
--   Methods Used:
--   1. High request count
--   2. Excessive 404/403 errors
--   3. Abnormal User-Agent patterns
--   4. Sensitive URL access attempts
--   5. High POST request ratio
--   6. Blacklisted IP detection (external file)
--   7. High bandwidth usage
--   8. Late-night odd traffic
-- Author: Aditi Patil, Pratiksha Patil
-- ===============================================================

logs = LOAD '$INPUT' USING TextLoader AS (line:chararray);

-- Extract log fields
parsed = FOREACH logs GENERATE
    REGEX_EXTRACT(line, '^(\\S+)', 1)           AS ip,
    REGEX_EXTRACT(line, '\\[(.*?)\\]', 1)       AS timestamp,
    REGEX_EXTRACT(line, '"(\\S+)', 1)           AS method,
    REGEX_EXTRACT(line, '"\\S+\\s(\\S+)', 1)    AS url,
    (int)REGEX_EXTRACT(line, '"\\S+\\s\\S+\\s\\S+"\\s(\\d+)', 1) AS status,
    (int)REGEX_EXTRACT(line, '"\\S+\\s\\S+\\s\\S+"\\s\\d+\\s(\\S+)', 1) AS bytes,
    REGEX_EXTRACT(line, '"[^"]*"\\s"([^"]*)"', 1) AS useragent;

-- (1) High Request Count
grp_all = GROUP parsed BY ip;
req_count = FOREACH grp_all GENERATE group AS ip, COUNT(parsed) AS total_requests;
sus_high_req = FILTER req_count BY total_requests > 20;

-- (2) 404/403 Errors
errors = FILTER parsed BY (status == 404 OR status == 403);
grp_errors = GROUP errors BY ip;
err_count = FOREACH grp_errors GENERATE group AS ip, COUNT(errors) AS error_requests;
sus_high_errors = FILTER err_count BY error_requests > 10;

-- (3) Abnormal User-Agent
sus_useragent = FILTER parsed BY
    (useragent MATCHES '.*curl.*' OR
     useragent MATCHES '.*bot.*' OR
     useragent MATCHES '.*python.*' OR
     useragent MATCHES '' OR
     useragent IS NULL);

-- (4) Sensitive URL access
sus_sensitive = FILTER parsed BY
    (url MATCHES '.*/admin.*' OR
     url MATCHES '.*/wp-.*' OR
     url MATCHES '.*/phpmyadmin.*' OR
     url MATCHES '.*/\\.git.*' OR
     url MATCHES '.*/\\.env.*' OR
     url MATCHES '.*/config.*');
sen_ips = FOREACH sus_sensitive GENERATE ip;

-- (5) High POST usage
only_post = FILTER parsed BY method == 'POST';
grp_post = GROUP only_post BY ip;
post_count = FOREACH grp_post GENERATE group AS ip, COUNT(only_post) AS pcount;
sus_post = FILTER post_count BY pcount > 10;

-- (6) Blacklist checking
blacklist = LOAD '/logs/blacklist.txt' USING TextLoader AS (ip:chararray);
sus_blacklist = JOIN blacklist BY ip, parsed BY ip;
black_ips = FOREACH sus_blacklist GENERATE parsed::ip AS ip;

-- (7) High bandwidth
bytes_per_ip = FOREACH grp_all GENERATE group AS ip, SUM(parsed.bytes) AS total_bytes;
sus_bandwidth = FILTER bytes_per_ip BY total_bytes > 5000000;

-- (8) Odd-hour traffic
odd_hour = FILTER parsed BY (timestamp MATCHES '.*:0[0-5]:.*');
odd_ips = FOREACH odd_hour GENERATE ip;

-- Combine all suspicious IPs
all_suspicious = UNION
    sus_high_req,
    sus_high_errors,
    sen_ips,
    sus_post,
    black_ips,
    sus_bandwidth,
    odd_ips;

distinct_ips = DISTINCT all_suspicious;

STORE distinct_ips INTO '/logs/final_suspicious_ips';
STORE sus_high_req INTO '/logs/stats/high_req';
STORE sus_high_errors INTO '/logs/stats/errors';
STORE sus_useragent INTO '/logs/stats/useragent';
STORE sen_ips INTO '/logs/stats/sensitive';
STORE sus_post INTO '/logs/stats/post';
STORE black_ips INTO '/logs/stats/blacklist';
STORE sus_bandwidth INTO '/logs/stats/bandwidth';
STORE odd_ips INTO '/logs/stats/odd';

-- END OF SCRIPT
