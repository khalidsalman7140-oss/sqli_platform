# التشغيل في ثلاث خطوات — المهندس خالد سلمان

## أ. على الكمبيوتر، من دون Render أو Telegram

**1. افتح طرفية Linux.** النظام الموصى به Ubuntu 24.04 مع Python 3.12. على Windows افتح PowerShell كمسؤول، نفّذ `wsl --install -d Ubuntu-24.04` ثم افتح Ubuntu بعد إعادة التشغيل إذا طلب Windows ذلك. نفّذ الأوامر التالية داخل Ubuntu، لا PowerShell:

```sh
sudo apt update
sudo apt install -y python3 python3-venv ca-certificates unzip
python3 --version
```

**2. فك المشروع ثم شغّل أمراً واحداً.** اذهب إلى المجلد الذي يحتوي الملف ZIP (في WSL يمكنك نسخه من Downloads إلى مجلد المنزل)، ثم:

```sh
unzip Khaled_Sentinel_v3.zip
cd sqli_platform
sh run-local.sh
```

**3. افتح المتصفح.** افتح `http://127.0.0.1:8000` ودخل باسم `khaled` وكلمة مرور اللوحة التي تظهر في الطرفية. موقع الاختبار الحقيقي عبر الوكيل هو `http://127.0.0.1:8100/login`؛ له كلمة مرور مختلفة يطبعها المشغّل. أوقف الخدمات بـ `Ctrl+C`. لا تشارك شاشة الطرفية أو ملف `runtime/workshop/credentials.json`. لتشغيل فحص سريع بلا فتح للمتصفح: `sh run-local.sh --check`؛ يتوقف بعد التحقق. لا يلزم ضبط أسرار أو تغيير Nginx لهذه التجربة.

## ب. ربط موقعك الحقيقي — ثلاث خطوات منفصلة

**1. انشر المركز وسجّل الموقع.** ارفع محتويات حزمة `Sentinel_Central_v3.zip` إلى جذر مستودع GitHub خاص. في Render اختر New → Blueprint واربط المستودع. اضبط `ADMIN_PASSWORD` (16 حرفاً فأكثر)، واستخدم قرص `/var/data` الدائم المحدد في المخطط. افتح رابط HTTPS، ثم Sites → Register site؛ احفظ الرمز مرة واحدة. عنوان المركز مثل `https://your-central.onrender.com`، وليس عنوان موقعك.

**2. ثبّت الوكيل على خادم الموقع.** اجعل التطبيق الأصلي يعمل على منفذ داخلي (المثال: `127.0.0.1:9000`). اختبره من نفس الخادم باستخدام `curl -I http://127.0.0.1:9000/`. من مجلد حزمة الوكيل:

```sh
sudo apt install -y python3 python3-venv ca-certificates
sudo sh deploy/install-agent.sh
sudoedit /etc/khaled-sentinel/agent.env
```

عدّل القيم داخل الملف، ولا تنشره: `CENTRAL_URL` = رابط المركز HTTPS؛ `AGENT_TOKEN` = الرمز من Sites؛ `UPSTREAM_URL=http://127.0.0.1:9000` أو منفذ تطبيقك الفعلي؛ `PUBLIC_ORIGIN` = رابط موقعك الخارجي HTTPS؛ `AGENT_PORT=8100`؛ `TRUSTED_PROXY_CIDRS=127.0.0.1/32` فقط إذا كان خادم الحافة المحلي يعيد كتابة XFF. عدّل `INSPECT_FIELDS` لتطابق أسماء حقول موقعك. أبقِ `ALLOW_INSECURE_LOCAL=false`.

```sh
sudo systemctl enable --now khaled-agent
sudo systemctl status khaled-agent --no-pager
curl -i http://127.0.0.1:8100/search?q=notebook
```

ظهور نبضة في **Agents** يثبت الاتصال، لكن لا يثبت مرور الزوار. إذا أردت تشخيص الخطأ: `sudo journalctl -u khaled-agent -n 50 --no-pager`.

**3. غيّر مسار المرور على بيئة اختبار أولاً.** احتفظ بنسخة من ملف الموقع الحالي قبل أي تغيير. إذا كنت تستخدم Nginx، ضع تعليمات `deploy/nginx-location.conf` داخل `server` الموجود، مع استبدال `location /` المتعارض لا تكراره؛ ثم `sudo nginx -t && sudo systemctl reload nginx`. إذا كنت تستخدم Apache، نفّذ `sudo a2enmod proxy proxy_http headers`، وضع `deploy/apache-vhost.conf` داخل VirtualHost العام مع الإبقاء على الشهادة؛ ثم `sudo apache2ctl configtest && sudo systemctl reload apache2`. لا تستخدم المقطعين معاً إن كان لديك خادم حافة واحد. إذا كان Apache أو Nginx ينفّذ PHP مباشرة فلا توجه الوكيل إلى منفذ FastCGI؛ أنشئ أولاً VirtualHost HTTP داخلياً لتطبيقك. لا تفتح 8100 أو 9000 للإنترنت. مع CDN لا تعتمد المثال قبل ضبط ثقة عناوين المزود ومنع تجاوز الحافة.

افتح موقعك العام وسجّل دخولاً عادياً وتحقق من بقاء وظيفة الموقع وزيادة `Analyzed` عند إرسال حقل مسموح. راقب صحة IP بناء على الشبكة الفعلية. في حال عطل، أعد ملف إعداد الخادم الأصلي ثم نفّذ فحص الصياغة وإعادة التحميل. لا تنفذ اختبارات هجومية على مواقع خارج نطاق التصريح.

## ج. تفعيل Telegram واختبار الإرسال

1. أنشئ بوتاً مخصصاً في `@BotFather`. افتح محادثة خاصة مع البوت وأرسل `/start`. احصل على معرّف المستخدم الرقمي من قناة موثوقة تملكها؛ لا تستخدم اسم المستخدم بدلاً منه. لا تشارك رمز البوت. استخدم إما `TELEGRAM_BOT_TOKEN` في أسرار Render، أو عيّن `SETTINGS_ENCRYPTION_KEY` في Render ثم أدخل الرمز مرة واحدة في اللوحة. لتوليد المفتاح في بيئة مثبّتة: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`؛ خزّنه سرياً خارج قاعدة البيانات.
2. في **Telegram Integration** أضف معرّف المحادثة الخاصة وحدد الأنواع ووقت التقرير UTC. مشاركة IP خيار معطّل افتراضياً. اضغط **Save settings** ثم **Send live connection test**. رمز Telegram لا يُعرض أو يُعاد من API. زر الاختبار يطلب إرسالاً حقيقياً عندما يكون الرمز صالحاً؛ ليس إرسالاً مجرّباً في حسابك.
3. أرسل `ماذا حدث اليوم؟` أو `/today` من الحساب المسموح. التقرير يقرأ قاعدة المنصة. لا تشغّل مثيلين للبوت ولا تستخدم webhook معه؛ التطبيق يستخدم polling. ملخص الساعة المختارة يغطي اليوم السابق UTC؛ تقرير المحادثة يغطي اليوم الحالي UTC.

## أعطال شائعة

- **Python 3.12 is required:** استخدم Ubuntu 24.04 أو `PYTHON=python3.12 sh run-local.sh`. ثبت `python3-venv`، ولا تستخدم `sudo pip`.
- **Address already in use:** أوقف النسخة السابقة أو حدد البرنامج المستمع بأمر `ss -ltn`؛ لا تقتل عملية مجهولة. المنافذ المحلية 8000 و8100 و9000.
- **Agent connected but no detections:** تأكد من مسار الحافة ومن اسم الحقل ونبضة `Analyzed`. الأجسام الكبيرة وmultipart ليست دليلاً على تغطية.
- **401 للوكيل:** راجع الرمز، خصوصاً بعد تدويره. **502:** راجع عنوان التطبيق الأصلي ومنفذه، لا عنوان Render.
- **Telegram 409:** استخدم بوتاً مخصصاً ولا تشغّل webhook أو نسخة أخرى. **Telegram 403:** تأكد من `/start` والمستخدم المسموح. لا تعطل تحقق TLS.
- **تعذّر فك ZIP على الهاتف:** نزّل الملف إلى Files/Downloads أولاً. إذا استخدمت الحزم المرقمة فكّها كلها في المكان نفسه. تشغيل الخادم يحتاج Linux، لا تطبيق إدارة الملفات.
