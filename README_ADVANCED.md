# 🛡️ نظام SOAR المتقدم - أتمتة الاستجابة للحوادث الأمنية

نظام SOAR (Security Orchestration, Automation and Response) متقدم الأ(features) لتطوير أدوات الأمن السيبراني.

## ✨ المميزات الرئيسية

### 1. 🧠 محرك قواعد قابل للتخصيص
- تحميل القواعد من ملفات YAML/JSON
- إضافة قواعد جديدة دون تعديل الكود
- شروط مرنة (الشدة، المصدر، الكلمات المفتاحية)
- قواعد افتراضية لكشف التصيد والبرمجيات الخبيثة وهجمات القوة الغاشمة

### 2. 📁 إدارة حالات متقدمة
- إضافة ملاحظات للحوادث
- تعيين الحوادث لمحققين معينين
- ربط الحوادث المرتبطة ببعضها
- الخط الزمني الكامل للحادث
- تتبع حالة الحادث من الاكتشاف حتى الإغلاق

### 3. 🎯 محاكي هجمات ذكي
- 8 سيناريوهات هجوم مختلفة:
  - حملة تصيد إلكتروني
  - برمجية فدية
  - هجوم قوة غاشمة SSH
  - تسريب بيانات
  - هجوم DDoS
  - نشاط PowerShell مشبوه
  - نطاق خبيث
  - رفع صلاحيات
- توليد حوادث وهمية لاختبار النظام
- قياس كفاءة الـ Playbooks

### 4. 🔌 تكامل مع APIs حقيقية
- **VirusTotal**: التحقق من IPs, Domains, Hashes
- **AbuseIPDB**: تقييم سمعة عناوين IP
- **Slack**: إرسال إشعارات للقنوات الأمنية
- **Telegram**: إرسال تنبيهات فورية
- (تتطلب مفاتيح API للتشغيل الفعلي)

### 5. 💾 قاعدة بيانات SQLite
- حفظ دائم لجميع الحوادث
- سجل تدقيق كامل (Audit Log)
- تخزين الـ Playbooks والقواعد
- مؤشرات التهديدات (Threat Intel)
- الاستمرارية بين الجلسات

### 6. 🌐 واجهة رسومية تفاعلية
- لوحة تحكم شاملة مع رسوم بيانية
- عرض جميع الحوادث وتفاصيلها
- إضافة ملاحظات مباشرة
- صفحة محاكاة الهجمات
-下载报告 JSON و CSV
- تصميم عربي كامل (RTL)

### 7. 📊 تقارير وتصدير
- تقرير JSON شامل
- تصدير CSV لبرنامج Excel
- إحصائيات النظام عبر API
- مقاييس أداء الـ Playbooks

## 🚀 التثبيت والتشغيل

### المتطلبات
```bash
pip install flask pyyaml requests
```

### التشغيل
```bash
python3 soar_advanced.py
```

سيبدأ الخادم على: `http://localhost:5000`

## 📖 استخدام الواجهة الرسومية

### الصفحة الرئيسية (لوحة التحكم)
- عرض إجمالي الحوادث
- حوادث اليوم
- توزيع الحوادث حسب الشدة والحالة
- رسوم بيانية تفاعلية
- آخر 10 حوادث

### صفحة الحوادث
- قائمة بجميع الحوادث
- تصفية حسب الشدة والحالة
- النقر لعرض التفاصيل الكاملة
- إضافة ملاحظات
- عرض المؤشرات (IOCs) وبيانات الإثراء

### صفحة محاكاة الهجمات
- اختيار عدد الحوادث المراد توليدها
- بدء المحاكاة بتوليد حوادث عشوائية
- عرض النتائج والانتقال للتفاصيل

### صفحة التقارير
- تنزيل تقرير JSON شامل
- تصدير CSV للتحليل
- عرض إحصائيات النظام

## 🔧 تكوين التكاملات الخارجية

أنشئ ملف `soar_config.yaml`:

```yaml
integrations:
  virustotal_key: "YOUR_VIRUSTOTAL_API_KEY"
  abuseipdb_key: "YOUR_ABUSEIPDB_API_KEY"
  slack_webhook: "https://hooks.slack.com/services/YOUR/WEBHOOK"
  telegram_bot_token: "YOUR_BOT_TOKEN"
  telegram_chat_id: "YOUR_CHAT_ID"
```

## 📂 هيكل الملفات

```
/workspace/
├── soar_advanced.py       # الكود الرئيسي للنظام
├── soar_database.db       # قاعدة بيانات SQLite
├── rules.yaml             # قواعد الكشف (YAML)
├── soar_config.yaml       # ملف التكوين (اختياري)
├── soar_advanced.log      # سجلات النظام
├── soar_full_report.json  # التقرير الشامل
├── incidents_report.csv   # تصدير الحوادث
└── README_ADVANCED.md     # هذا الملف
```

## 🎯 أمثلة على الاستخدام

### إنشاء حادث برمجيًا
```python
from soar_advanced import SOARSystem

soar = SOARSystem()

incident_id = soar.create_incident(
    title="هجوم تصيد مستهدف",
    description="تم إرسال رسائل بريد إلكتروني تحتوي على روابط خبيثة",
    severity="high",
    source="email_gateway",
    iocs=["malicious-link.com", "192.168.1.100"],
    tags=["phishing", "email"]
)
```

### إضافة ملاحظة
```python
soar.case_manager.add_comment(
    incident_id=1,
    author="analyst_ali",
    content="تم التحقق من الرابط وهو بالفعل خبيث"
)
```

### تعيين حادث
```python
soar.case_manager.assign_incident(
    incident_id=1,
    assignee="ahmed mohamed",
    assigner="soc_manager"
)
```

### ربط حادثين
```python
soar.case_manager.link_incidents(
    parent_id=1,
    child_id=2,
    relationship="same_campaign"
)
```

### تشغيل محاكاة
```python
# توليد 10 حوادث وهمية
incident_ids = soar.attack_simulator.run_simulation(count=10, delay=1.0)
```

### الحصول على الإحصائيات
```python
stats = soar.get_statistics()
print(f"إجمالي الحوادث: {stats['total_incidents']}")
print(f"حسب الشدة: {stats['by_severity']}")
```

## 🔐 الإجراءات الأمنية المتاحة

- `isolate_endpoint`: عزل نقطة النهاية المصابة
- `block_ip`: حظر عنوان IP على الجدار الناري
- `block_url`: حظر نطاق أو رابط
- `notify_soc`: إرسال تنبيه لفريق SOC
- `collect_forensics`: جمع الأدلة الجنائية
- `reset_credentials`: إعادة تعيين بيانات الاعتماد
- `notify_management`: إشعار الإدارة للحوادث الحرجة

## 📈 مقاييس الـ Playbooks

النظام يتتبع:
- عدد مرات التنفيذ
- نسبة النجاح
- آخر وقت تنفيذ
- متوسط وقت الاستجابة

## 🛠️ التطوير المستقبلي

ميزات مقترحة للإصدارات القادمة:
- [ ] دعم قواعد البيانات PostgreSQL/MySQL
- [ ] تكامل مع Microsoft Sentinel
- [ ] تكامل مع Splunk Phantom
- [ ] محرر قواعد بصري (GUI)
- [ ] ذكاء اصطناعي لتصنيف الحوادث
- [ ] نظام تنبيهات متقدم
- [ ] دعم Docker و Kubernetes
- [ ] API authentication و RBAC

## 📝 الترخيص

هذا المشروع مفتوح المصدر للاستخدام التعليمي والبحثي.

## 👨‍💻 المساهمة

المساهمات مرحب بها! يرجى فتح Issue أو Pull Request.

---

**تم التطوير بواسطة:** نظام SOAR المتقدم للأمن السيبراني  
**الإصدار:** 2.0  
**التاريخ:** 2026
