# 只读取 OpenClash 已生成的监听映射，不输出节点、订阅地址或密码。
doc = YAML.safe_load(File.read(ARGV.fetch(0)), aliases: true)
listeners = doc.fetch("listeners")
entries = listeners.select { |l| l["port"].to_s == "17891" }
abort unless entries.size == 1
entry = entries.first
abort unless entry["type"] == "socks" && entry["listen"] == "127.0.0.1" &&
             entry["proxy"] == "ResGW-Auto" && !entry["rule"]
print(entry["udp"] == true ? "udp" : "tcp")
