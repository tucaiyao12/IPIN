# 设备服务器 · 最小闭环原型

只用 Python 标准库，不联网、不装包。

## 组成
- `hq.py` 总部：接收节点上报 JSON，统一存本地文件 `hq_data.json`，提供查询接口和网页。
- `node.py` 设备节点：上报设备信息 + 指定文件夹文件清单与文本摘要，心跳保活。
- 检索：关键词索引 + 分类（扩展名/关键词规则），在 `hq.py` 的 `ai_retrieve()`，真 AI 模型以后替换这个函数即可，接口不变。

## 怎么跑
```bash
# 1. 起总部
python3 hq.py --port 8765

# 2. 每台设备跑一个节点（把文件夹换成要上报的目录）
python3 node.py --hq http://127.0.0.1:8765 --dir ./sample --id my-pc
python3 node.py --hq http://127.0.0.1:8765 --dir ./sample2 --id old-phone

# 3. 查询
curl "http://127.0.0.1:8765/api/search?q=英语"
curl "http://127.0.0.1:8765/api/nodes"
# 或浏览器打开 http://127.0.0.1:8765
```
节点默认每 30 秒心跳一次；`--once` 只上报一次就退出。

## 接口
- `POST /report` 节点上报（node_id、device、files[]）
- `POST /heartbeat` 心跳
- `GET /api/search?q=` 跨所有节点检索
- `GET /api/nodes` 节点列表与在线状态
