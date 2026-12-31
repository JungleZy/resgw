# 只处理当前专用入口选中的单一节点，结果仅传给网关后台。
doc = YAML.safe_load(File.read(ARGV.fetch(0)), aliases: true)
nodes = doc.fetch("proxies").select { |p| p["name"] == ARGV.fetch(1) }
abort unless nodes.size == 1
n = nodes.first
fields = ["type", "server", "port", "cipher", "sni", "udp", "udp-over-tcp", "password"].map { |k| n[k].to_s }
abort if fields.any? { |f| f.include?("\0") }
print fields.join("\0")
