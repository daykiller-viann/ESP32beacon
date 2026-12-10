from flask import Flask, render_template, request, jsonify, Response
import psutil
import subprocess
import threading
import time
import os

app = Flask(__name__)

# Status global untuk progress
format_status = {
    "running": False,
    "output": "",
    "done": False,
    "success": False
}

def get_removable_devices():
    """Ambil daftar device removable (USB/SD Card)"""
    devices = []
    try:
        # Baca dari /sys/block untuk cek removable
        for disk in os.listdir('/sys/block'):
            removable_path = f'/sys/block/{disk}/removable'
            if os.path.exists(removable_path):
                with open(removable_path, 'r') as f:
                    if f.read().strip() == '1':
                        # Ambil ukuran
                        size_path = f'/sys/block/{disk}/size'
                        size = 0
                        if os.path.exists(size_path):
                            with open(size_path, 'r') as f:
                                size = int(f.read().strip()) * 512  # dalam bytes
                        
                        size_gb = round(size / (1024**3), 2)
                        devices.append({
                            "name": disk,
                            "path": f"/dev/{disk}",
                            "size_gb": size_gb
                        })
    except Exception as e:
        print(f"Error reading devices: {e}")
    return devices

def format_device(device_path, label, queue):
    """Jalankan proses format di background"""
    try:
        # Unmount device dulu kalau sedang mounted
        for part in psutil.disk_partitions():
            if part.device.startswith(device_path):
                subprocess.run(['sudo', 'umount', part.device], 
                             capture_output=True, timeout=30)
        
        # Format ke FAT32
        cmd = ['sudo', 'mkfs.vfat', '-F', '32', '-n', label, device_path]
        
        queue["output"] += f"▶ Menjalankan: {' '.join(cmd)}\n"
        
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        
        for line in process.stdout:
            queue["output"] += line
            time.sleep(0.05)
        
        process.wait()
        
        if process.returncode == 0:
            queue["output"] += f"\n✅ Berhasil! {device_path} sudah diformat ke FAT32 dengan label '{label}'\n"
            queue["success"] = True
        else:
            queue["output"] += f"\n❌ Format gagal dengan kode error: {process.returncode}\n"
            queue["success"] = False
            
    except Exception as e:
        queue["output"] += f"\n❌ Error: {str(e)}\n"
        queue["success"] = False
    finally:
        queue["running"] = False
        queue["done"] = True

@app.route('/')
def index():
    devices = get_removable_devices()
    return render_template('index.html', devices=devices)

@app.route('/api/devices')
def api_devices():
    return jsonify(get_removable_devices())

@app.route('/api/format', methods=['POST'])
def api_format():
    data = request.json
    device = data.get('device')
    label = data.get('label', 'SDCARD')
    confirm = data.get('confirm', False)
    
    # Validasi
    if not confirm:
        return jsonify({"error": "Konfirmasi diperlukan"}), 400
    
    if format_status["running"]:
        return jsonify({"error": "Format sedang berjalan"}), 400
    
    # Cek apakah device valid (harus removable)
    devices = get_removable_devices()
    valid_device = any(d['path'] == device for d in devices)
    
    if not valid_device:
        return jsonify({"error": "Device tidak valid atau bukan removable"}), 400
    
    # Reset status
    format_status["running"] = True
    format_status["output"] = f"🔧 Memulai format {device}...\n"
    format_status["done"] = False
    format_status["success"] = False
    
    # Jalankan di thread terpisah
    thread = threading.Thread(
        target=format_device, 
        args=(device, label, format_status)
    )
    thread.start()
    
    return jsonify({"message": "Format dimulai", "device": device})

@app.route('/api/status')
def api_status():
    return jsonify(format_status)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
