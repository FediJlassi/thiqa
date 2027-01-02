"""Generate the synthetic Tunisian SMS corpus and its template-held-out split.

Usage: python detection_v2/make_corpus.py
"""

import random
import re
import string
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

if not __package__:  # executed as a script: make `detection_v2` importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from detection_v2.brands import BRANDS, get_all_official_domains

SEED = 42
RENDERS_PER_TEMPLATE = 20
TEST_TEMPLATES_PER_CELL = 3
STYLES = ("ar", "arz", "fr", "tn")
ARABIC_STYLES = {"ar", "arz"}
HEADER = ("label", "style", "campaign", "message")
DATA_DIR = Path(__file__).resolve().parent / "data"

# brands.py has no category field (only comments), so pools are listed by key.
BANKS = ("STB", "BH Bank", "ATB", "BTS", "UBCI", "UIB", "Amen Bank")
TELECOMS = ("Ooredoo Tunisia", "Orange Tunisia", "Tunisie Telecom")
WALLETS = ("D17",)
UTILITIES = ("STEG", "SONEDE")

# Brands without a verified domain: phish {brand} only, never given a .tn domain.
EXTRA_BANKS = ("BIAT", "BNA", "Attijari Bank", "Banque Zitouna", "Flouci", "TunPay")
EXTRA_TELECOMS = ("Lycamobile", "Topnet", "Globalnet")
EXTRA_BRANDS = [*EXTRA_BANKS, *EXTRA_TELECOMS]

PHISH_BRANDS = {
    "bank_tunpay": (BANKS, EXTRA_BANKS),
    "telecom": (TELECOMS, EXTRA_TELECOMS),
    "otp_link": (BANKS + WALLETS + TELECOMS, tuple(EXTRA_BRANDS)),
}

PHISH_TEMPLATES = {
    "road_fine": [
        ("fr", "Avis d'amende impayée dossier {dossier} ({amount} DT). Régularisez sous 48h pour éviter une majoration : {url}"),
        ("fr", "Police routière : excès de vitesse enregistré le {date}. Répondez OUI pour activer le lien et régler {amount} DT avant blocage du compte : {url}"),
        ("ar", "مخالفة مرورية غير خالصة ملف رقم {dossier} بمبلغ {amount} د.ت. يرجى الخلاص خلال 48 ساعة عبر {url}"),
        ("ar", "شرطة المرور: تم تسجيل تجاوز سرعة بتاريخ {date}. أجب بنعم لتفعيل الرابط وخلاص {amount} د.ت لتفادي تجميد الحساب: {url}"),
        ("arz", "عندك خطية مرور ما تخلصتش ملف {dossier} بـ {amount} دينار. خلص في ظرف 48 ساعة من هنا {url}"),
        ("arz", "مخالفة رادار نهار {date}، جاوب بنعم باش يتفعل الرابط وخلص {amount} دينار قبل الخطية الإضافية: {url}"),
        ("tn", "3andek khatya morour dossier {dossier} ({amount} DT). Khalles fi 48h bech tetfeda majoration: {url}"),
        ("tn", "Radar nhar {date}: jweb b OUI bech yethal el lien w khalles {amount} DT 9bal ma yetbloka comptek: {url}"),
    ],
    "poste_d17": [
        ("fr", "La Poste : votre colis n°{dossier} est bloqué en douane. Réglez {amount} DT de frais : {url}"),
        ("fr", "D17 : votre compte sera suspendu le {date}. Confirmez vos identifiants ici:{url}"),
        ("ar", "البريد التونسي: طردك رقم {dossier} محجوز في الديوانة. يرجى دفع {amount} د.ت عبر الرابط {url}"),
        ("ar", "تطبيق D17: يرجى تحيين بياناتك قبل {date} لتفادي غلق الحساب من هنا:{url}"),
        ("arz", "البوسطة التونسية: الكولي متاعك رقم {dossier} محبوس في الديوانة، خلص {amount} دينار باش يوصلك: {url}"),
        ("arz", "حسابك D17 باش يتسكر نهار {date}، ادخل ثبت معلوماتك من هنا:{url}"),
        ("tn", "La Poste: el colis mte3ek {dossier} mahbous fel diwana. Khalles {amount} DT hne: {url}"),
        ("tn", "Compte D17 bech yetsaker nhar {date}, od5ol thabet ma3loumetek:{url}"),
    ],
    "bank_tunpay": [
        ("fr", "{brand} : activité suspecte détectée le {date}. Votre compte sera suspendu, confirmez votre CIN et carte : {url}"),
        ("fr", "TunPay : paiement de {amount} DT en attente. Validez votre carte bancaire immédiatement : {url}"),
        ("ar", "{brand}: تم رصد عملية مشبوهة بتاريخ {date}. يرجى تأكيد رقم البطاقة والرقم السري لتفادي التجميد: {url}"),
        ("ar", "خدمة TunPay: لديك دفع معلق بقيمة {amount} د.ت. يرجى تأكيد بطاقتك البنكية فورا عبر: {url}"),
        ("arz", "{brand}: لاحظنا حركة غريبة في حسابك نهار {date}. ادخل ثبت بطاقتك البنكية قبل ما يتبلوكا: {url}"),
        ("arz", "تطبيق TunPay: فما خلاص بـ {amount} دينار يستنى فيك، أكد بطاقتك البنكية توة من هنا: {url}"),
        ("tn", "{brand}: fama 3amaleya ghariba fi comptek nhar {date}. Od5ol confirmi cartek w code PIN hne: {url}"),
        ("tn", "TunPay: paiement b {amount} DT en attente, validi cartek bancaire tawa mel lien hedha: {url}"),
    ],
    "telecom": [
        ("fr", "{brand} : facture impayée de {amount} DT. Votre ligne {phone} sera coupée sous 24h : {url}"),
        ("fr", "Alerte {brand} : votre numéro {phone} expire le {date}. Renouvelez votre abonnement ici : {url}"),
        ("ar", "{brand}: فاتورة غير خالصة بقيمة {amount} د.ت. سيتم قطع الخط {phone} خلال 24 ساعة: {url}"),
        ("ar", "تنبيه {brand}: سينتهي تفعيل رقمك {phone} بتاريخ {date}. يرجى التحيين لتفادي التعطيل: {url}"),
        ("arz", "{brand}: عندك فاتورة بـ {amount} دينار، خطك {phone} باش يتقص بعد 24 ساعة. خلص من هنا {url}"),
        ("arz", "إشعار {brand}: رقمك {phone} باش يقف نهار {date}. جدد بياناتك توة باش ما يتسكرش: {url}"),
        ("tn", "{brand}: fatoura b {amount} DT ma tkhalsetch. Nomerok {phone} bech yet9as fi 24h: {url}"),
        ("tn", "Alerte {brand}: nomerok {phone} bech yekef nhar {date}. Jadded ma3loumetek tawa hne: {url}"),
    ],
    "otp_linkless": [
        ("fr", "Bonjour, j'ai envoyé un code par erreur au {phone}. Merci de me transférer le code SMS reçu."),
        ("ar", "مرحبا، أرسلت رمز تحقق بالخطأ إلى رقمك {phone}، الرجاء إعادة إرساله لي فورا."),
        ("arz", "عسلامة بعثتلك كود بالغلط على {phone}، بربي عاود ابعثهولي توة ضروري."),
        ("tn", "3aslema b3athtlek code OTP bel ghalet 3la {phone}, yarham weldik ab3athouli tawa."),
        # marketplace buyer, courier, WhatsApp code forwarding (one of each per style)
        ("fr", "Bonjour, je suis intéressé par votre annonce sur Tayara. Je vous ai versé {amount} DT, vous allez recevoir un code par SMS : envoyez-le-moi pour confirmer la réservation."),
        ("fr", "Livreur à l'appareil : votre colis est avec moi mais vous étiez absent à {time}. Donnez-moi le code reçu par SMS pour reprogrammer la livraison."),
        ("fr", "Salut, désolé, j'ai mis ton numéro {phone} par erreur sur mon WhatsApp. Tu peux me donner le code à 6 chiffres qui vient d'arriver ?"),
        ("ar", "السلام عليكم، أريد شراء السلعة المعروضة في السوق الإلكترونية بمبلغ {amount} د.ت. وصلك رمز على هاتفك، أرسله لي حتى يتأكد الدفع."),
        ("ar", "معك مندوب التوصيل، لدي طرد باسمك ولم أجدك على الساعة {time}. أملِ علي الرمز الذي وصلك في رسالة قصيرة لتأكيد موعد جديد."),
        ("ar", "حماية واتساب: هناك محاولة دخول إلى حسابك المرتبط بالرقم {phone}. لتأمينه أرسل إلينا الرمز المكون من 6 أرقام الذي وصلك الآن."),
        ("arz", "عسلامة خويا، شفت الأنونس متاعك في الماركت بلاص وباش نشريها بـ {amount} دينار. جاك كود في ميساج، ابعثهولي باش تتأكد الريزرفاسيون."),
        ("arz", "أنا الليفرور، الكولي متاعك عندي وما لقيتكش مع {time}. قلي الكود اللي جاك في الميساج باش نبدلولك الموعد."),
        ("arz", "سامحني خويا، حطيت نومروك {phone} بالغلط في الواتساب متاعي. بالله أعطيني الستة أرقام اللي وصلوك توة."),
        ("tn", "Salam, n7eb nechri el 7aja elli 7attitha fi Marketplace. Bch nab3athlek {amount} DT, jek code fi SMS, a3tihouli bech yet2akked el paiement."),
        ("tn", "M3ak el livreur, 3andi colis b esmek w ma l9itekch m3a {time}. 9olli el code elli jek bel message bech n3awed nji ghodwa."),
        ("tn", "Sama7ni khouya, ktebt nomrouk {phone} bel ghalta w ena n7el fi WhatsApp. Forwardili el code b 6 ar9am elli wsolek."),
    ],
    "otp_link": [
        ("fr", "Support {brand} : pour annuler le débit de {amount} DT, envoyez-nous le code OTP reçu par SMS ou cliquez {url}"),
        ("ar", "دعم {brand}: لإلغاء سحب {amount} د.ت، أرسل رمز OTP الذي وصلك أو ادخل عبر الرابط {url}"),
        ("arz", "خدمة حرفاء {brand}: باش نلغيو قصان {amount} دينار ابعثلنا كود التحقق وإلا ادخل هوني {url}"),
        ("tn", "Support {brand}: bech nfasskhou debit b {amount} DT ab3ath el code SMS wala od5ol hne {url}"),
    ],
}

# (style, brand pool, text). {url} always resolves to the chosen brand's own domain.
OTP_SENDERS = BANKS + WALLETS + TELECOMS
LEGIT_TEMPLATES = {
    "legit_bank": [
        ("fr", BANKS, "{brand} : virement reçu de {amount} DT le {date}. Détails sur votre espace client {url}"),
        ("fr", BANKS, "{brand} : retrait DAB de {amount} DT le {date}. Si vous n'êtes pas à l'origine de l'opération, appelez votre agence."),
        ("ar", BANKS, "{brand}: تم إيداع {amount} د.ت في حسابك بتاريخ {date}. للاطلاع على التفاصيل: {url}"),
        ("ar", BANKS, "{brand}: عملية دفع بالبطاقة بقيمة {amount} د.ت يوم {date}. إن لم تكن أنت من قام بها اتصل بفرعك."),
        ("arz", BANKS, "{brand}: دخلتلك {amount} دينار في حسابك نهار {date}. تنجم تشوف التفاصيل في {url}"),
        ("arz", BANKS, "{brand}: كارطتك الجديدة حاضرة في الفرع من نهار {date}. جيب معاك بطاقة التعريف. معلومات: {url}"),
        ("tn", BANKS, "{brand}: wsoltek {amount} DT fi comptek nhar {date}. Tfasil 3la {url}"),
        ("tn", BANKS, "{brand}: khlast b carte {amount} DT nhar {date}. Ken mouch enti, kallem el agence mte3ek."),
    ],
    "legit_gov_poste": [
        ("fr", ("La Poste Tunisienne",), "{brand} : votre colis {dossier} est arrivé au bureau. Retrait avec CIN avant le {date}. Suivi : {url}"),
        ("fr", ("ATTT",), "{brand} : votre rendez-vous de visite technique est confirmé le {date}, réf {dossier}. Infos : {url}"),
        ("ar", ("La Poste Tunisienne",), "البريد التونسي: طردك رقم {dossier} جاهز للتسليم بمكتب البريد إلى غاية {date}. تتبع الطرد: {url}"),
        ("ar", ("Douanes tunisiennes",), "الديوانة التونسية: تم تسجيل تصريحك عدد {dossier} بتاريخ {date}. للاستعلام: {url}"),
        ("arz", UTILITIES, "{brand}: فاتورتك بـ {amount} دينار حضرت، تنجم تخلصها قبل {date} في أقرب فرع ولا على {url}"),
        ("arz", WALLETS, "{brand}: بعثت {amount} دينار للرقم {phone} نهار {date}. العملية تمت بنجاح."),
        ("tn", ("La Poste Tunisienne",), "{brand}: el colis {dossier} wsel lel bureau, ija hezzou b carte CIN 9bal {date}. Suivi: {url}"),
        ("tn", ("CNAM",), "{brand}: dossier remboursement {dossier} t9bel, {amount} DT bech yod5lou lel compte nhar {date}. Tfasil: {url}"),
        ("fr", ("La Poste Tunisienne",), "{brand} : votre colis {dossier} vous attend au guichet. Présentez le code de retrait {otp} et votre CIN sur place avant le {date}."),
        ("ar", ("La Poste Tunisienne",), "البريد التونسي: وصل طردك {dossier} إلى مكتب البريد. استظهر برمز الاستلام {otp} وبطاقة التعريف عند الشباك قبل {date}."),
        ("arz", ("La Poste Tunisienne",), "{brand}: الكولي متاعك {dossier} وصل للبوسطة. ورّي الكود {otp} للموظف في الڨيشي قبل {date}، ما تبعثو لحد بالميساج."),
        ("tn", ("La Poste Tunisienne",), "{brand}: colis {dossier} yestanna fik fel bousta. Warri el code {otp} fel guichet m3a el CIN 9bal {date}."),
    ],
    "legit_telecom": [
        ("fr", TELECOMS, "{brand} : recharge de {amount} DT effectuée sur le {phone}. Merci de votre fidélité."),
        ("fr", TELECOMS, "{brand} : votre facture de {amount} DT est disponible. Paiement avant le {date} en boutique ou sur {url}"),
        ("ar", TELECOMS, "{brand}: تم شحن رصيد الرقم {phone} بمبلغ {amount} د.ت بنجاح. شكرا لوفائك."),
        ("ar", TELECOMS, "{brand}: فاتورتك بقيمة {amount} د.ت جاهزة، آخر أجل للدفع {date}. يمكنك الاطلاع عليها في {url}"),
        ("arz", TELECOMS, "{brand}: تشرجى {amount} دينار في نومرو {phone}. يعيشك على ثقتك."),
        ("arz", TELECOMS, "{brand}: الفورفي متاعك يوفى نهار {date}. تحب تجددو؟ شوف العروض على {url}"),
        ("tn", TELECOMS, "{brand}: tcharja {amount} DT 3la {phone}. Ya3tik essa7a 3la fidelitek."),
        ("tn", TELECOMS, "{brand}: forfait internet mte3ek youfa nhar {date}. Chouf el 3oroudh ejdod 3la {url}"),
    ],
    "legit_otp": [
        ("fr", OTP_SENDERS, "{brand} : votre code de vérification est {otp}. Ne le communiquez à personne."),
        ("fr", OTP_SENDERS, "Code {otp} pour valider votre paiement de {amount} DT. Ne le partagez pas, {brand} ne vous le demandera jamais."),
        ("ar", OTP_SENDERS, "{brand}: رمز التحقق الخاص بك هو {otp}. لا تشاركه مع أي شخص."),
        ("ar", OTP_SENDERS, "الرمز {otp} صالح لمدة 5 دقائق لتأكيد دفع {amount} د.ت. لا تعطه لأحد، موظفو {brand} لن يطلبوه منك أبدا."),
        ("arz", OTP_SENDERS, "{brand}: الكود متاعك {otp}. ما تعطيه لحتى حد، حتى كان قالك من عندنا."),
        ("arz", OTP_SENDERS, "باش تكمل خلاص {amount} دينار حط الكود {otp}. ما تبعثو لحد، {brand} عمرها ما تطلبو منك."),
        ("tn", OTP_SENDERS, "{brand}: code mte3ek {otp}. Ma ta3tih l 7ad, 7atta ken 9allek men 3anna."),
        ("tn", OTP_SENDERS, "Code {otp} bech tkammel paiement {amount} DT. Ma tab3thou l 7ad, {brand} 3omrha ma totlbou mennek."),
        ("fr", OTP_SENDERS, "Votre connexion {brand} : saisissez {otp} dans l'application. Ce code est personnel, aucun conseiller ne doit vous le réclamer."),
        ("ar", OTP_SENDERS, "لإتمام الدخول إلى حسابك لدى {brand} أدخل {otp} في التطبيق. هذا الرمز سري فلا ترسله لأي كان."),
        ("arz", OTP_SENDERS, "{otp} هو كود الدخول لكونت {brand}. خليه عندك، لا تقولو في التليفون لا تبعثو في ميساج."),
        ("tn", OTP_SENDERS, "Bech tod5ol l compte {brand} ekteb {otp} fel application. El code hedha lik enti bark, ma t9oulou l 7ad."),
    ],
    "legit_casual": [
        ("fr", (), "Salut {name}, on se retrouve à {time} à {place} ? Dis-moi si ça te va."),
        ("fr", (), "{name}, je t'ai rendu les {amount} DT, regarde ton compte quand tu peux. Merci encore !"),
        ("ar", (), "صباح الخير {name}، موعدنا اليوم على الساعة {time} في {place}. أراك هناك."),
        ("ar", (), "{name}، وصلت الأمانة وشكرا جزيلا. سأتصل بك يوم {date} إن شاء الله."),
        ("arz", (), "عسلامة {name}، نتقابلو مع {time} في {place}؟ قلي كان يساعدك."),
        ("arz", (), "يا {name} ما تنساش تجيب معاك {amount} دينار متاع الكورة، نلعبو نهار {date}."),
        ("tn", (), "Ya {name} winek? Rani nestanna fik fi {place} men {time}, kallemni ki tousel."),
        ("tn", (), "{name} nomrou jdid mte3i {phone}, sajlou 3andek w kallemni ghodwa."),
        ("fr", (), "Coucou {name}, le code de la porte de l'immeuble c'est {otp}. Si ça ne marche pas appelle-moi au {phone}."),
        ("ar", (), "{name}، استلم أخي الطرد من البريد. إذا احتجت شيئا اتصل به على الرقم {phone}."),
        ("arz", (), "{name} كود الباب متاع العمارة {otp}، كي توصل كلمني ولا كلم ماما على {phone}."),
        ("tn", (), "{name} el colis mte3i bech yji lyoum, ken ma l9ewnich a3tihom nomrou {phone} w ab3athli SMS."),
    ],
}

NAMES = {
    "latin": ("Ahmed", "Amira", "Yassine", "Mariem", "Skander", "Ines", "Khalil", "Rim", "Hamza", "Salma"),
    "arabic": ("أحمد", "أميرة", "ياسين", "مريم", "إسكندر", "إيناس", "خليل", "ريم", "حمزة", "سلمى"),
}
PLACES = {
    "latin": ("Lac 2", "La Marsa", "Ennasr", "Bardo", "Ariana", "Sousse", "Menzah 6", "Sfax"),
    "arabic": ("البحيرة", "المرسى", "النصر", "باردو", "أريانة", "سوسة", "المنزه", "صفاقس"),
}

LOOKALIKE_DOMAINS = {
    "road_fine": ("amende-tn.com", "attt-paiement.info", "police-route-tn.net", "radar-tunisie.online",
                  "khatya-morour.xyz", "amendes-gov-tn.top", "infraction-route.site", "attt.com.tn-amende.click"),
    "poste_d17": ("poste-tn.info", "laposte-tunisie.com", "suivi-colis-tn.top", "d17-tn.online",
                  "d17-verification.net", "poste.tn.colis-douane.xyz", "douane-colis.site", "d17-app.click"),
    "bank_tunpay": ("tunpay-secure.com", "tunpay-tn.online", "banque-verif.info", "espace-client-tn.top",
                    "carte-bancaire-tn.site", "tunpay.validation-carte.xyz", "ebanking-tn.net", "confirm-carte.click"),
    "telecom": ("facture-mobile-tn.com", "ooredoo-tn.info", "orange-tunisie.top", "telecom-facture.online",
                "renouvellement-ligne.site", "ooredoo.tn.facture-impayee.xyz", "tt-facture.net", "ma-ligne-tn.click"),
    "otp_link": ("annulation-debit.com", "support-otp-tn.info", "remboursement-tn.top", "service-client-tn.online",
                 "otp-verification.site", "stb.com.tn.annuler-debit.xyz", "assistance-sms.net", "stop-debit.click"),
}
PHISH_TLDS = ("com", "net", "info", "top", "xyz", "online", "site", "click")
PHISH_PATHS = ("", "login", "verify", "paiement", "secure/login", "pay.php", "confirm", "client/update", "tn/index.html")
QUERY_KEYS = ("id", "ref", "token", "s", "session")
LEGIT_PATHS = {
    "legit_bank": ("", "", "/fr", "/particuliers", "/contact"),
    "legit_gov_poste": ("", "", "/fr", "/services", "/contact"),
    "legit_telecom": ("", "", "/fr", "/particuliers", "/offres"),
}
# Fixed mix per template so each one sees every URL family.
URL_KINDS = ("lookalike",) * 13 + ("bitly",) * 2 + ("tinyurl",) * 2 + ("ip",) * 3


@dataclass(frozen=True)
class Template:
    tid: str
    label: str
    style: str
    campaign: str
    text: str
    brands: tuple[str, ...] = ()


@dataclass(frozen=True)
class Row:
    tid: str
    label: str
    style: str
    campaign: str
    message: str


def build_templates() -> list[Template]:
    specs = [("phish", c, s, (), t) for c, items in PHISH_TEMPLATES.items() for s, t in items]
    specs += [("legit", c, s, b, t) for c, items in LEGIT_TEMPLATES.items() for s, b, t in items]
    templates = [
        Template(f"{label}-{campaign}-{style}-{i:02d}", label, style, campaign, text, brands)
        for i, (label, campaign, style, brands, text) in enumerate(specs)
    ]
    assert len({t.tid for t in templates}) == len({t.text for t in templates}) == len(templates) == 104
    cells = Counter((t.label, t.style) for t in templates)
    assert cells == {(label, s): 13 for label in ("phish", "legit") for s in STYLES}, cells
    return templates


def token(rng: random.Random, low: int, high: int) -> str:
    return "".join(rng.choices(string.ascii_letters + string.digits, k=rng.randint(low, high)))


def make_amount(rng: random.Random) -> str:
    whole = rng.choice((rng.randint(5, 99), rng.randint(100, 480)))
    return str(whole) if rng.random() < 0.5 else f"{whole}.{rng.choice(('00', '50', '25', '75', '90', '500'))}"


def make_dossier(rng: random.Random) -> str:
    return rng.choice((
        f"TN-{rng.randint(10000, 99999)}",
        f"{rng.choice((2026, 2027))}-{rng.randint(1000, 9999)}",
        str(rng.randint(100000, 999999)),
        f"{''.join(rng.choices(string.ascii_uppercase, k=2))}{rng.randint(10000, 99999)}",
    ))


def make_date(rng: random.Random) -> str:
    day = date(2026, 1, 1) + timedelta(days=rng.randrange(730))
    return day.strftime(rng.choice(("%d/%m/%Y", "%d/%m")))


def make_phone(rng: random.Random) -> str:
    digits = f"{rng.choice('259')}{rng.randrange(10**7):07d}"
    spaced = f"{digits[:2]} {digits[2:5]} {digits[5:]}"
    return rng.choice((digits, spaced, f"+216{digits}", f"+216 {digits}", f"+216 {spaced}"))


def make_phish_url(rng: random.Random, campaign: str, brand: str | None, kind: str) -> str:
    if kind in ("bitly", "tinyurl"):
        host = "bit.ly" if kind == "bitly" else "tinyurl.com"
        return f"{rng.choice(('https://', 'http://', ''))}{host}/{token(rng, 6, 8)}"

    path = rng.choice(PHISH_PATHS)
    if rng.random() < 0.6 or not path:
        path += f"?{rng.choice(QUERY_KEYS)}={token(rng, 5, 10)}"
    if kind == "ip":
        return f"http://185.220.101.{rng.randint(1, 254)}/{path}"

    host = rng.choice(LOOKALIKE_DOMAINS[campaign])
    if brand and rng.random() < 0.5:
        slug = re.sub(r"[^a-z0-9]", "", brand.lower())
        host = f"{slug}-{rng.choice(('client', 'secure', 'verif', 'tn', 'support'))}.{rng.choice(PHISH_TLDS)}"
    return f"{rng.choice(('https://', 'https://', 'http://', 'http://', ''))}{host}/{path}"


def make_legit_url(rng: random.Random, campaign: str, brand: str) -> str:
    prefix = rng.choice(("https://www.", "https://", "www.", ""))
    return prefix + rng.choice(BRANDS[brand]) + rng.choice(LEGIT_PATHS[campaign])


def pick_brand(rng: random.Random, template: Template) -> str | None:
    if template.label == "legit":
        return rng.choice(template.brands) if template.brands else None
    if "{brand}" not in template.text:
        return None
    listed, extra = PHISH_BRANDS[template.campaign]
    return rng.choice(extra if rng.random() < 0.3 else listed)


def render(rng: random.Random, template: Template, url_kind: str) -> tuple[str, str | None]:
    text = template.text
    script = "arabic" if template.style in ARABIC_STYLES else "latin"
    brand = pick_brand(rng, template)
    url = None
    if "{url}" in text:
        if template.label == "phish":
            url = make_phish_url(rng, template.campaign, brand, url_kind)
            if rng.random() < 0.15:  # sloppy senders glue the link to the colon
                text = text.replace(": {url}", ":{url}")
        else:
            url = make_legit_url(rng, template.campaign, brand)
    message = text.format(
        brand=brand,
        url=url,
        amount=make_amount(rng),
        dossier=make_dossier(rng),
        date=make_date(rng),
        phone=make_phone(rng),
        otp="".join(rng.choices(string.digits, k=rng.randint(4, 6))),
        name=rng.choice(NAMES[script]),
        place=rng.choice(PLACES[script]),
        time=f"{rng.randint(8, 21):02d}:{rng.choice(('00', '15', '30', '45'))}",
    )
    return re.sub(r"[\t\r\n]+", " ", message).strip(), url


def generate_rows(templates: list[Template], rng: random.Random) -> list[Row]:
    rows = []
    seen_messages: set[str] = set()
    seen_phish_urls: set[str] = set()
    for template in templates:
        for kind in rng.sample(URL_KINDS, RENDERS_PER_TEMPLATE):
            for _ in range(1000):
                message, url = render(rng, template, kind)
                reused_url = template.label == "phish" and url in seen_phish_urls
                if message not in seen_messages and not reused_url:
                    break
            else:
                raise RuntimeError(f"Not enough slot variety for {template.tid}")
            seen_messages.add(message)
            if template.label == "phish" and url:
                seen_phish_urls.add(url)
            rows.append(Row(template.tid, template.label, template.style, template.campaign, message))
    return rows


def split_is_valid(templates: list[Template], test_tids: set[str]) -> bool:
    test = [t for t in templates if t.tid in test_tids]
    train = [t for t in templates if t.tid not in test_tids]
    campaigns = {t.campaign for t in templates}
    linkless = sorted(t.style for t in test if t.campaign == "otp_linkless")
    return (
        {t.campaign for t in test} == campaigns
        and {t.campaign for t in train} == campaigns
        and linkless == sorted(STYLES)  # exactly one per style
    )


def select_test_tids(templates: list[Template], rng: random.Random) -> set[str]:
    """Draw 3 templates per (label, style) cell until the campaign constraints hold."""
    cells: dict[tuple[str, str], list[str]] = {}
    for t in templates:
        cells.setdefault((t.label, t.style), []).append(t.tid)
    for _ in range(100_000):
        chosen = {tid for tids in cells.values() for tid in rng.sample(tids, TEST_TEMPLATES_PER_CELL)}
        if split_is_valid(templates, chosen):
            return chosen
    raise RuntimeError("No valid template split found")


def write_tsv(path: Path, rows: list[Row]) -> None:
    lines = ["\t".join(HEADER)]
    lines += ["\t".join((r.label, r.style, r.campaign, r.message)) for r in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def print_stats(name: str, rows: list[Row]) -> None:
    print(f"\n== {name}: {len(rows)} rows, {len({r.tid for r in rows})} templates ==")
    print("  labels:", dict(sorted(Counter(r.label for r in rows).items())))
    print("  styles:", dict(sorted(Counter(r.style for r in rows).items())))
    row_counts = Counter((r.label, r.campaign) for r in rows)
    tid_counts = Counter((label, campaign) for _, label, campaign in {(r.tid, r.label, r.campaign) for r in rows})
    print(f"  {'label':<6} {'campaign':<16} {'templates':>9} {'rows':>5}")
    for (label, campaign), count in sorted(row_counts.items()):
        print(f"  {label:<6} {campaign:<16} {tid_counts[label, campaign]:>9} {count:>5}")


def main() -> None:
    official = get_all_official_domains()
    fakes = {d for domains in LOOKALIKE_DOMAINS.values() for d in domains}
    assert not any(f == d or f.endswith("." + d) for f in fakes for d in official)

    templates = build_templates()
    rows = generate_rows(templates, random.Random(SEED))
    # Separate RNG: editing slot generators must not silently reshuffle the split.
    test_tids = select_test_tids(templates, random.Random(SEED))
    train_tids = {t.tid for t in templates} - test_tids

    train = [r for r in rows if r.tid in train_tids]
    test = [r for r in rows if r.tid in test_tids]

    assert set(train_tids).isdisjoint(test_tids)
    assert {r.tid for r in train}.isdisjoint({r.tid for r in test})
    assert (len(train_tids), len(test_tids)) == (80, 24)
    assert (len(rows), len(train), len(test)) == (2080, 1600, 480)
    for part in (train, test):
        assert all(n == RENDERS_PER_TEMPLATE for n in Counter(r.tid for r in part).values())
        assert all(n % RENDERS_PER_TEMPLATE == 0 for n in Counter(r.campaign for r in part).values())

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for name, part in (("corpus", rows), ("train", train), ("test", test)):
        write_tsv(DATA_DIR / f"{name}.tsv", part)
        print_stats(name, part)


if __name__ == "__main__":
    main()
