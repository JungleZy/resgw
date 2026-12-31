# OpenClash 会重写 profile、ntp 和 sniffer，重新生成指定配置时保留实测值。
require 'yaml'
file = ARGV.fetch(0)
data = YAML.load_file(file)
group = Array(data['proxy-groups']).find { |g| g['name'] == 'LAN-Exit' }
exit unless group && data.dig('rule-providers', 'ai-cn', 'path') == './rule_provider/lanexit/current/ai-cn.mrs'
config = YAML.load_file('/etc/lanexit/overrides.yaml')
config.each { |key, value| data[key] = value }
group['proxies'] = File.exist?('/etc/lanexit/airport') ? ['Airport-Auto', 'Private-VPS'] : ['Private-VPS', 'Airport-Auto']
File.open(file + '.lanexit', 'w', 0600) { |f| f.write(YAML.dump(data)) }
File.rename(file + '.lanexit', file)
