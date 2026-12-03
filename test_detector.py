from detector import cek_phishing


def test_url_relatif_aman():
    hasil = cek_phishing("https://www.wikipedia.org/wiki/Phishing")
    assert hasil["status"] == "Relatif Aman"
    assert hasil["skor"] < 25


def test_url_ip_dan_kata_kunci_berisiko_tinggi():
    hasil = cek_phishing("http://192.168.1.50/login/verifikasi-akun")
    assert hasil["status"] == "Berisiko Tinggi"
    assert hasil["skor"] >= 50
    assert hasil["jumlah_indikator"] >= 2


def test_url_tld_berisiko_dan_karakter_at():
    hasil = cek_phishing("https://bank.example.com@secure-login.xyz/reset")
    assert hasil["skor"] >= 50
    assert hasil["jumlah_indikator"] >= 2


if __name__ == "__main__":
    test_url_relatif_aman()
    test_url_ip_dan_kata_kunci_berisiko_tinggi()
    test_url_tld_berisiko_dan_karakter_at()
    print("Semua unit test detector.py berhasil!")
    def test_url_pendek():
    assert cek_phishing("https://bit.ly/cek-hadiah")["skor"] >= 15