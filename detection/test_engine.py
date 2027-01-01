from detector import analyze_url, correlate, score_sms
assert analyze_url("https://www.poste.tn/x")["score"] == 0
assert analyze_url("walletedinar.com")["score"] >= 0.65          # cited by La Poste as not theirs
assert analyze_url("http://poste.tn.evil.com")["score"] >= 0.65
assert score_sms("salut ca va")["verdict"] == "allow"
ev = [{"t":0,"msisdn":"A","type":"smishing"},{"t":100,"msisdn":"A","type":"sim_swap"}] + \
     [{"t":200+i,"msisdn":"A","type":"otp"} for i in range(3)]
assert correlate(ev)[0]["severity"] == "critical"
assert correlate([e for e in ev if e["type"]!="sim_swap"]) == []
print("all tests pass")
