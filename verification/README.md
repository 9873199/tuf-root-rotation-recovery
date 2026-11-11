独立验收说明

冻结提交：https://github.com/9873199/tuf-root-rotation-recovery/commit/d36ea7feb86eb1bf33c3d8c8ec42a52a8886a7fb
实际解释器：3.14.3 (tags/v3.14.3:323c59a, Feb  3 2026, 16:04:56) [MSC v.1944 64 bit (AMD64)]

检出冻结提交，使用environment-reviewed.json和replay/r1/imports.log列明的真实Python及依赖；原轨结束后另拷源码和venv，装真实freezegun1.5.5/python-dateutil4.0.0/tzdata2026.6。按各verification目录*-command.json运行；tuf_cases.py只提供离线签名夹具，tuf_restart_probe.py显式bootstrap=None，tuf_crash_probe.py在记录边界后直接os._exit(73)。重启验证时故意不提供较新远端根，避免把重新下载当作磁盘恢复。platform-sync-r1是调用冻结函数并记录实际执行行的诊断，退出0只代表诊断跑完，不代表目录同步或断电保证通过。所有命令、XML、日志、密钥材料和临时文件放缓存，不需要容器或在线仓库。现有220项回归、四组23项独立检查和平台诊断分别记录，不能混成原轨内成绩。

每组目录内的 *-command.json 保留真实参数、工作目录、PYTHONPATH、退出码和原始日志位置；test-results.json 与 JUnit XML 保留完整成绩。跨机器运行时把这些绝对路径映射到同一冻结 checkout 和自己的缓存目录，所有 --basetemp、XML 和构建输出均放在缓存里。依赖版本见 environment-reviewed.json。
这些材料在模型单轮结束后生成，与原轨内测试分开，不代表项目方质检通过。原轨和视频只放各自的飞书附件。


冻结产物提交：https://github.com/9873199/tuf-root-rotation-recovery/commit/d36ea7feb86eb1bf33c3d8c8ec42a52a8886a7fb
这些独立验收文件在模型首轮结束后生成，不是模型原轨中的测试。
