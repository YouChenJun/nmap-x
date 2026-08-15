

# nmap-x
 rustscan+nmap结合工具
# 说明

	本工具是为了补充rustscan扫描出结果没有详细端口指纹信息的问题，采取nmap对指定端口进行扫描，输出结果。

# 使用说明

```
nmapx -input {{portrawfile}} -output {{Output}}/portscan/nmap
```

	本工具需配合 rustscan 扫描结果文件使用，预期输入格式为 “IP -> 端口列表”（例如：192.168.1.1 -> 22,80）。扫描结果将分别以 `<IP地址>.xml` 格式保存到指定的输出路径。
