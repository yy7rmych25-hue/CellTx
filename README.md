# CellTx

ระบบแลกเปลี่ยนมูลค่าแบบ Cell ledger + Proof of Contribution (ต้นแบบเพื่อการทดลอง ยังไม่ใช่เงินจริง)

## ติดตั้ง

```bash
python3 -m pip install -r requirements.txt   # ต้องใช้ cryptography รุ่นที่มี ML-DSA
```

## รัน

```bash
python3 -m unittest discover -s tests -v     # ชุดทดสอบโจมตี 10 รายการ
python3 scripts/run_local.py                 # node 5 ตัว พอร์ต 9001-9005 คุยกันผ่าน TCP
python3 scripts/run_local.py --attack        # มีคนพยายามใช้เงินซ้ำ และ node3 เซ็นโหวตขัดกัน
python3 sim/economy_sim.py                   # จำลองเศรษฐกิจ 20 ปี
```

## โครงสร้าง

| ไฟล์ | หน้าที่ |
| --- | --- |
| `celltx/crypto.py` | hash, กุญแจคู่ Ed25519 + ML-DSA-44, ลายเซ็นที่ต้องผ่านทั้งสอง |
| `celltx/tx.py` | รูปแบบธุรกรรม (chain_id, nonce, prev, expiry ...) |
| `celltx/ledger.py` | บัญชีแบบเซลล์ และขั้นตอนตรวจธุรกรรม |
| `celltx/consensus.py` | สุ่มกรรมการ (นับเงินลงทุนไม่เกิน K), เกณฑ์เกิน 2/3, แบ่งรางวัลมีเพดาน + โบนัสความหลากหลาย |
| `celltx/node.py` | node: รับธุรกรรม, เสนอ, โหวต, ปิดรอบ, ลงโทษ |
| `celltx/net.py` | ส่งข้อความระหว่าง node ผ่าน TCP |
| `celltx/cluster.py` | เครือข่ายจำลองในหน่วยความจำ สำหรับทดสอบ |
| `tests/` | ทดสอบการทำงานปกติและการโจมตี |

## สิ่งที่ต้นแบบนี้ยังทำแบบง่าย

- hash ใช้ SHA3-256 (ในเอกสารเสนอ BLAKE3 เปลี่ยนได้ที่ `crypto.H`)
- การสุ่มกรรมการใช้ hash ของสถานะล่าสุด ยังไม่ใช่ VRF จริง
- คะแนนการมีส่วนร่วมนับแค่การโหวต ยังไม่วัดการเก็บข้อมูลและการส่งต่อ
- ยอดลงทุนของ node ตั้งไว้ในโค้ด ยังไม่ผูกกับธุรกรรมล็อกเหรียญ
- ช่องทางระหว่าง node ยังไม่เข้ารหัส (Noise + ML-KEM อยู่ในขั้น 3.2)
