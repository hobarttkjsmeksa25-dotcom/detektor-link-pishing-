from detector import cek_phishing

def test_url_aman():
    hasil = cek_phishing("https://google.com")
    assert hasil["skor"] < 25

def test_url_bahaya():
    hasil = cek_phishing("http://192.168.1.1/login")
    assert hasil["skor"] >= 50

if __name__ == "__main__":
    test_url_aman()
    test_url_bahaya()
    print("Semua unit test berhasil!")