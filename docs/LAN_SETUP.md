# ขั้น 3.2: รัน CellTx บนคอม 3 เครื่องในวงแลน

ทุกเครื่องต้องต่อ Wi-Fi หรือเน็ตบ้านวงเดียวกัน ใช้เวลาราว 15 นาที

## 1. ติดตั้งบนทุกเครื่อง

ต้องมี Python 3.10 ขึ้นไปและ git

```bash
git clone https://github.com/yy7rmych25-hue/CellTx.git
cd CellTx
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests      # ควรขึ้น OK
```

Windows ใช้ `py` แทน `python3`

## 2. หา IP ของแต่ละเครื่อง

| ระบบ | คำสั่ง |
| --- | --- |
| Mac | `ipconfig getifaddr en0` |
| Windows | `ipconfig` แล้วดูบรรทัด IPv4 Address |
| Linux | `hostname -I` |

## 3. สร้างกุญแจและไฟล์เครือข่าย (ทำเครื่องเดียว)

ใส่ IP จริงแทนตัวอย่าง:

```bash
python3 -m celltx.devnet --nodes node1=192.168.1.10 node2=192.168.1.11 node3=192.168.1.12
```

จะได้โฟลเดอร์ `devnet/` ที่มี `network.json`, `node1.key`, `node2.key`, `node3.key`, `faucet.key`
คัดลอกทั้งโฟลเดอร์ `devnet/` ไปไว้ในโฟลเดอร์ `CellTx` ของอีก 2 เครื่อง (AirDrop, USB หรือแชร์ไฟล์)
ไฟล์ `.key` คือกุญแจลับ ห้ามขึ้น GitHub (ตั้ง .gitignore กันไว้แล้ว)

## 4. เปิด node เครื่องละตัว

```bash
python3 -m celltx.run --network devnet/network.json --key devnet/node1.key   # เครื่องที่ 1
python3 -m celltx.run --network devnet/network.json --key devnet/node2.key   # เครื่องที่ 2
python3 -m celltx.run --network devnet/network.json --key devnet/node3.key   # เครื่องที่ 3
```

ถ้าเครื่องถามเรื่อง firewall ให้กดอนุญาตการเชื่อมต่อขาเข้า (พอร์ต 9100)
เมื่อครบ 3 เครื่อง จะเห็น `secure channel up` และ `finalized epoch ...` ทุก 3 วินาที

## 5. ลองใช้งาน (เปิด Terminal ใหม่ที่เครื่องไหนก็ได้)

```bash
python3 -m celltx.cli --network devnet/network.json new --out alice.key
python3 -m celltx.cli --network devnet/network.json send --key devnet/faucet.key --to <ที่อยู่ของ alice> --amount 100
python3 -m celltx.cli --network devnet/network.json --node node2 receive --key alice.key
python3 -m celltx.cli --network devnet/network.json --node node3 balance --key alice.key
python3 -m celltx.cli --network devnet/network.json status
```

`status` แสดงรอบปัจจุบัน, ราก state (ต้องตรงกันทุกเครื่อง) และ `finality_seconds` คือเวลาจริงตั้งแต่ส่งจนสิ้นสุด

## 6. การทดลองที่ควรทำ

| ทดลอง | ผลที่ควรเห็น |
| --- | --- |
| ปิด Wi-Fi เครื่องหนึ่ง 30 วินาที | ระบบหยุดปิดรอบ (3 เครื่องต้องครบ) แล้วเดินต่อเองเมื่อต่อกลับ |
| ปิด node เครื่องหนึ่ง (Ctrl+C) แล้วเปิดใหม่ | node นั้นขึ้นว่า `behind at epoch 0` แล้ว `caught up` และ state ตรงกับเครื่องอื่น |
| ส่งเงินก้อนเดียวกันซ้ำผ่านคนละเครื่อง | ผ่านรายการเดียว และกระเป๋านั้นถูกพักใช้ |

ข้อควรรู้: เครือข่าย 3 node ต้องมีครบทั้ง 3 ถึงจะปิดรอบได้ (ต้องได้เกิน 2 ใน 3)
ถ้าอยากให้ระบบทนเครื่องดับได้ 1 ตัว ใช้ 4 node เช่น เปิด node4 บนเครื่องที่ 1 เพิ่มอีกตัวด้วยพอร์ตอื่น
(`node4=192.168.1.10:9101`)

## 7. ข้อมูลไม่หายเมื่อปิดเปิด node

แต่ละ node บันทึกทุกรอบที่ปิดแล้วไว้ที่ `data/<ชื่อ node>-<รหัสเครือข่าย>.jsonl` พอเปิดใหม่จะอ่านกลับมา **ตรวจลายเซ็นทุกรอบซ้ำ** แล้วต่อจากเดิม ยอดเงินจึงไม่หาย

- อยากเริ่มใหม่จากศูนย์: เพิ่ม `--fresh` ท้ายคำสั่ง run
- ไฟล์ถูกแก้หรือเสีย: node จะไม่เชื่อ ใช้เฉพาะรอบที่ตรวจผ่าน แล้วดึงส่วนที่เหลือจาก node อื่น
- สร้าง `devnet` ใหม่ = เครือข่ายใหม่ ไฟล์จะใช้ชื่อใหม่เอง ไม่ปนกับของเก่า
- ขนาดไฟล์ราว 1 MB ต่อนาทีต่อ node (ลายเซ็นทนควอนตัมใหญ่) พอสำหรับทดสอบเป็นชั่วโมง ระบบ snapshot ย่อไฟล์จะทำในขั้นถัดไป
- โฟลเดอร์ `data/` ไม่ขึ้น GitHub
