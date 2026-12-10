#include <SPI.h>
#include <SD.h>

#define SD_CS 15

void setup() {
  Serial.begin(115200);
  Serial.println("\n=== SD CARD TEST ===");
  
  pinMode(SD_CS, OUTPUT);
  digitalWrite(SD_CS, HIGH);
  delay(500);
  
  Serial.println("Inisialisasi SPI...");
  SPI.begin(14, 17, 13, SD_CS);
  delay(500);
  
  Serial.println("Mencoba SD.begin()...");
  
  // Coba berbagai kecepatan
  for(int speed = 400000; speed <= 4000000; speed *= 2) {
    Serial.print("Coba speed ");
    Serial.print(speed);
    Serial.print(" Hz... ");
    
    if(SD.begin(SD_CS, SPI, speed)) {
      Serial.println("BERHASIL!");
      
      uint8_t cardType = SD.cardType();
      if(cardType == CARD_NONE) {
        Serial.println("ERROR: Tidak ada SD card terdeteksi!");
      } else {
        String cardName;
        if(cardType == CARD_MMC) cardName = "MMC";
        else if(cardType == CARD_SD) cardName = "SDSC";
        else if(cardType == CARD_SDHC) cardName = "SDHC";
        
        uint64_t cardSize = SD.cardSize() / (1024 * 1024);
        Serial.print("Tipe: ");
        Serial.println(cardName);
        Serial.print("Ukuran: ");
        Serial.print(cardSize);
        Serial.println(" MB");
        
        // Test tulis file
        File testFile = SD.open("/test.txt", FILE_WRITE);
        if(testFile) {
          testFile.println("SD Card OK!");
          testFile.close();
          Serial.println("Test tulis file: BERHASIL");
        } else {
          Serial.println("Test tulis file: GAGAL");
        }
      }
      return;
    } else {
      Serial.println("GAGAL");
    }
  }
  
  Serial.println("\n=== SEMUA KECEPATAN GAGAL ===");
  Serial.println("Kemungkinan:");
  Serial.println("1. SD card tidak diformat FAT32");
  Serial.println("2. Kabel CS/MOSI/MISO/SCK longgar");
  Serial.println("3. SD card rusak");
  Serial.println("4. Modul SD card rusak");
}

void loop() {
  delay(1000);
}
