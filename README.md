# CellTx

ระบบแลกเปลี่ยนมูลค่าแบบ Cell ledger + Proof of Contribution (ต้นแบบเพื่อการทดลอง ยังไม่ใช่เงินจริง)

## ติดตั้ง

```bash
python3 -m pip install -r requirements.txt   # ต้องใช้ cryptography รุ่นที่มี ML-DSA
```

## รัน

```bash
python3 -m unittest discover -s tests -v     # ทดสอบ 16 รายการ รวมการโจมตีและเครือข่าย
python3 scripts/run_local.py                 # node 5 ตัว พอร์ต 9001-9005 คุยกันผ่าน TCP
python3 scripts/run_local.py --attack        # มีคนพยายามใช้เงินซ้ำ และ node3 เซ็นโหวตขัดกัน
python3 sim/economy_sim.py                   # จำลองเศรษฐกิจ 20 ปี
```

## รันข้ามเครื่องในวงแลน (ขั้น 3.2)

ดู [docs/LAN_SETUP.md](docs/LAN_SETUP.md)

ทดสอบในกลุ่มด้วยวอลเล็ตบนมือถือ: ดู [docs/GROUP_TEST.md](docs/GROUP_TEST.md)

## โครงสร้าง

| ไฟล์ | หน้าที่ |
| --- | --- |
| `celltx/crypto.py` | hash, กุญแจคู่ Ed25519 + ML-DSA-44, ลายเซ็นที่ต้องผ่านทั้งสอง |
| `celltx/tx.py` | รูปแบบธุรกรรม (chain_id, nonce, prev, expiry ...) |
| `celltx/ledger.py` | บัญชีแบบเซลล์ และขั้นตอนตรวจธุรกรรม |
| `celltx/consensus.py` | สุ่มกรรมการ (นับเงินลงทุนไม่เกิน K), เกณฑ์เกิน 2/3, แบ่งรางวัลมีเพดาน + โบนัสความหลากหลาย |
| `celltx/node.py` | node: รับธุรกรรม, เสนอ, โหวต, ปิดรอบ, ลงโทษ |
| `celltx/secure.py` | ช่องทางเข้ารหัสระหว่าง node: X25519 + ML-KEM-768, ยืนยันตัวด้วยลายเซ็นคู่, ChaCha20-Poly1305 |
| `celltx/net.py` | ส่งข้อความระหว่าง node, ตอบคำถามจากกระเป๋าเงิน, ตามข้อมูลให้ทันเมื่อ node ตามหลัง |
| `celltx/devnet.py`, `config.py` | สร้างกุญแจและ network.json สำหรับหลายเครื่อง |
| `celltx/run.py` | รัน node หนึ่งตัวจาก network.json |
| `celltx/cli.py` | กระเป๋าเงินแบบคำสั่ง: new, balance, send, receive, status |
| `celltx/cluster.py` | เครือข่ายจำลองในหน่วยความจำ สำหรับทดสอบ |
| `tests/` | ทดสอบการทำงานปกติและการโจมตี |

## สิ่งที่ต้นแบบนี้ยังทำแบบง่าย

- hash ใช้ SHA3-256 (ในเอกสารเสนอ BLAKE3 เปลี่ยนได้ที่ `crypto.H`)
- การสุ่มกรรมการใช้ hash ของสถานะล่าสุด ยังไม่ใช่ VRF จริง
- คะแนนการมีส่วนร่วมนับแค่การโหวต ยังไม่วัดการเก็บข้อมูลและการส่งต่อ
- ยอดลงทุนของ node ตั้งไว้ในโค้ด ยังไม่ผูกกับธุรกรรมล็อกเหรียญ
- node ไม่บันทึกข้อมูลลงดิสก์ ถ้าปิดแล้วเปิดใหม่จะขอข้อมูลย้อนหลังจาก node อื่น (ถ้าปิดทุกตัวพร้อมกัน เครือข่ายเริ่มใหม่)
- ช่องทางเข้ารหัสออกแบบตามแนว Noise XX แต่เขียนเอง ยังไม่ผ่านการตรวจสอบจากผู้เชี่ยวชาญ

## สถานะและคำเตือน

CellTx เป็นต้นแบบเพื่อการทดลองและการเรียนรู้ **ไม่ใช่เงินจริง ไม่ใช่การลงทุน และไม่มีการเสนอขายเหรียญ**
ยังไม่ผ่านการตรวจสอบความปลอดภัยจากภายนอก ห้ามใช้กับทรัพย์สินที่มีมูลค่าจริง

This is an experimental prototype. It is not money, not an investment and no coin is offered for sale.

## License

โค้ดแกนกลางใช้ [Apache License 2.0](LICENSE) ใช้ แก้ไข และต่อยอดได้ทั้งเชิงพาณิชย์และไม่ใช่เชิงพาณิชย์
แต่ license นี้ไม่ได้ให้สิทธิ์ใช้ชื่อหรือเครื่องหมายการค้า ดู [TRADEMARKS.md](TRADEMARKS.md)
