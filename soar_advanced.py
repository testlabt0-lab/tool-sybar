#!/usr/bin/env python3
"""
نظام SOAR المتقدم - أتمتة الاستجابة للحوادث الأمنية
المميزات:
- محرك قواعد قابل للتخصيص (YAML/JSON)
- إدارة حالات متقدمة مع ملاحظات وتعيين
- محاكي هجمات ذكي
- تكامل مع APIs حقيقية (VirusTotal, AbuseIPDB, Slack)
- قاعدة بيانات SQLite للاستمرارية
- واجهة رسومية Flask
- تقارير PDF وCSV
"""

import json
import yaml
import sqlite3
import hashlib
import logging
import requests
import threading
import time
import random
import csv
import os
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum
from flask import Flask, render_template_string, jsonify, request, redirect, url_for

# ==================== التكوين والثوابت ====================

class Severity(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class IncidentStatus(Enum):
    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    CLOSED = "closed"

class ThreatType(Enum):
    MALWARE = "malware"
    PHISHING = "phishing"
    C2 = "c2"
    SCANNER = "scanner"
    BRUTEFORCE = "bruteforce"
    DDoS = "ddos"
    DATA_EXFIL = "data_exfiltration"

# إعداد السجلات
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('soar_advanced.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger('SOAR_Advanced')

# ==================== قاعدة البيانات ====================

class DatabaseManager:
    """إدارة قاعدة بيانات SQLite"""
    
    def __init__(self, db_path: str = "soar_database.db"):
        self.db_path = db_path
        self.init_db()
    
    def init_db(self):
        """تهيئة جداول قاعدة البيانات"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # جدول الحوادث
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                source TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                assigned_to TEXT,
                enrichment_data TEXT,
                iocs TEXT,
                tags TEXT
            )
        ''')
        
        # جدول الملاحظات
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id INTEGER,
                author TEXT,
                content TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (incident_id) REFERENCES incidents(id)
            )
        ''')
        
        # جدول الحوادث المرتبطة
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS related_incidents (
                parent_id INTEGER,
                child_id INTEGER,
                relationship_type TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (parent_id) REFERENCES incidents(id),
                FOREIGN KEY (child_id) REFERENCES incidents(id)
            )
        ''')
        
        # جدول الـ Playbooks
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS playbooks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                description TEXT,
                rules TEXT,
                actions TEXT,
                enabled BOOLEAN DEFAULT 1,
                execution_count INTEGER DEFAULT 0,
                last_executed TIMESTAMP,
                success_rate REAL DEFAULT 0.0
            )
        ''')
        
        # جدول سجل التدقيق
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                user TEXT,
                details TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        
        # جدول مؤشرات التهديدات
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS threat_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT UNIQUE NOT NULL,
                type TEXT NOT NULL,
                threat_type TEXT,
                confidence INTEGER,
                source TEXT,
                last_seen TIMESTAMP,
                is_active BOOLEAN DEFAULT 1
            )
        ''')
        
        conn.commit()
        conn.close()
        logger.info("تم تهيئة قاعدة البيانات بنجاح")
    
    def execute_query(self, query: str, params: tuple = (), fetch: bool = False):
        """تنفيذ استعلام SQL"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        cursor.execute(query, params)
        
        if fetch:
            result = cursor.fetchall()
            conn.close()
            return result
        
        conn.commit()
        conn.close()
        return cursor.lastrowid
    
    def log_audit(self, action: str, user: str = "system", details: str = ""):
        """تسجيل حدث في سجل التدقيق"""
        self.execute_query(
            "INSERT INTO audit_log (action, user, details) VALUES (?, ?, ?)",
            (action, user, details)
        )

# ==================== محرك القواعد ====================

class RuleEngine:
    """محرك قواعد قابل للتخصيص باستخدام YAML/JSON"""
    
    def __init__(self, rules_file: str = "rules.yaml"):
        self.rules_file = rules_file
        self.rules = []
        self.load_rules()
    
    def load_rules(self):
        """تحميل القواعد من ملف YAML أو JSON"""
        if not os.path.exists(self.rules_file):
            self.create_default_rules()
            return
        
        try:
            with open(self.rules_file, 'r', encoding='utf-8') as f:
                if self.rules_file.endswith('.yaml') or self.rules_file.endswith('.yml'):
                    self.rules = yaml.safe_load(f)
                else:
                    self.rules = json.load(f)
            
            if isinstance(self.rules, dict):
                self.rules = self.rules.get('rules', [])
            
            logger.info(f"تم تحميل {len(self.rules)} قاعدة من {self.rules_file}")
        except Exception as e:
            logger.error(f"خطأ في تحميل القواعد: {e}")
            self.create_default_rules()
    
    def create_default_rules(self):
        """إنشاء قواعد افتراضية"""
        default_rules = [
            {
                "name": "Phishing Detection",
                "description": "كشف حوادث التصيد",
                "conditions": {
                    "severity": ["high", "critical"],
                    "keywords": ["phishing", "email", "suspicious link"]
                },
                "actions": ["isolate_endpoint", "block_url", "notify_soc"],
                "enabled": True
            },
            {
                "name": "Malware Outbreak",
                "description": "تفشي البرمجيات الخبيثة",
                "conditions": {
                    "severity": ["critical"],
                    "keywords": ["malware", "ransomware", "trojan"]
                },
                "actions": ["isolate_endpoint", "collect_forensics", "block_hash", "notify_management"],
                "enabled": True
            },
            {
                "name": "Brute Force Attack",
                "description": "هجوم القوة الغاشمة",
                "conditions": {
                    "source": ["firewall", "ids"],
                    "keywords": ["bruteforce", "multiple failed login"]
                },
                "actions": ["block_ip", "reset_credentials", "notify_admin"],
                "enabled": True
            }
        ]
        
        self.rules = default_rules
        
        # حفظ القواعد في ملف YAML
        with open(self.rules_file, 'w', encoding='utf-8') as f:
            yaml.dump({"rules": default_rules}, f, allow_unicode=True, default_flow_style=False)
        
        logger.info(f"تم إنشاء ملف القواعد الافتراضي: {self.rules_file}")
    
    def evaluate(self, incident: dict) -> List[dict]:
        """تقييم الحادث ضد القواعد وإرجاع الإجراءات المطابقة"""
        matched_rules = []
        
        for rule in self.rules:
            if not rule.get('enabled', True):
                continue
            
            conditions = rule.get('conditions', {})
            match = True
            
            # التحقق من الشدة
            if 'severity' in conditions:
                if incident.get('severity') not in conditions['severity']:
                    match = False
            
            # التحقق من المصدر
            if 'source' in conditions:
                if incident.get('source') not in conditions['source']:
                    match = False
            
            # التحقق من الكلمات المفتاحية
            if 'keywords' in conditions:
                description = incident.get('description', '').lower()
                title = incident.get('title', '').lower()
                text = f"{description} {title}"
                
                if not any(keyword.lower() in text for keyword in conditions['keywords']):
                    match = False
            
            if match:
                matched_rules.append(rule)
                logger.info(f"القاعدة '{rule['name']}' تطابقت مع الحادث {incident.get('id')}")
        
        return matched_rules
    
    def add_rule(self, rule: dict):
        """إضافة قاعدة جديدة"""
        self.rules.append(rule)
        self.save_rules()
        logger.info(f"تم إضافة القاعدة: {rule.get('name')}")
    
    def save_rules(self):
        """حفظ القواعد في الملف"""
        with open(self.rules_file, 'w', encoding='utf-8') as f:
            yaml.dump({"rules": self.rules}, f, allow_unicode=True, default_flow_style=False)

# ==================== التكامل مع APIs الخارجية ====================

class ExternalIntegrations:
    """التكامل مع خدمات خارجية"""
    
    def __init__(self, config: dict = None):
        self.config = config or {}
        self.virustotal_key = self.config.get('virustotal_key', '')
        self.abuseipdb_key = self.config.get('abuseipdb_key', '')
        self.slack_webhook = self.config.get('slack_webhook', '')
        self.telegram_bot_token = self.config.get('telegram_bot_token', '')
        self.telegram_chat_id = self.config.get('telegram_chat_id', '')
    
    def check_virustotal(self, indicator: str, indicator_type: str) -> dict:
        """التحقق من مؤشر عبر VirusTotal"""
        if not self.virustotal_key:
            return {"error": "VirusTotal API key not configured"}
        
        try:
            if indicator_type == 'ip':
                url = f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}"
            elif indicator_type == 'domain':
                url = f"https://www.virustotal.com/api/v3/domains/{indicator}"
            elif indicator_type == 'hash':
                url = f"https://www.virustotal.com/api/v3/files/{indicator}"
            else:
                return {"error": "Unsupported indicator type"}
            
            headers = {'x-apikey': self.virustotal_key}
            response = requests.get(url, headers=headers, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    "success": True,
                    "data": data.get('data', {}),
                    "source": "VirusTotal"
                }
            else:
                return {"error": f"VirusTotal API error: {response.status_code}"}
        
        except Exception as e:
            return {"error": str(e)}
    
    def check_abuseipdb(self, ip: str) -> dict:
        """التحقق من عنوان IP عبر AbuseIPDB"""
        if not self.abuseipdb_key:
            return {"error": "AbuseIPDB API key not configured"}
        
        try:
            url = "https://api.abuseipdb.com/api/v2/check"
            params = {'ipAddress': ip, 'maxAgeInDays': 90}
            headers = {'Key': self.abuseipdb_key, 'Accept': 'application/json'}
            
            response = requests.get(url, headers=headers, params=params, timeout=10)
            
            if response.status_code == 200:
                data = response.json()
                return {
                    "success": True,
                    "data": data.get('data', {}),
                    "source": "AbuseIPDB"
                }
            else:
                return {"error": f"AbuseIPDB API error: {response.status_code}"}
        
        except Exception as e:
            return {"error": str(e)}
    
    def send_slack_notification(self, message: str, channel: str = "#security-alerts") -> bool:
        """إرسال إشعار إلى Slack"""
        if not self.slack_webhook:
            logger.warning("Slack webhook not configured")
            return False
        
        try:
            payload = {
                "channel": channel,
                "username": "SOAR Bot",
                "icon_emoji": ":shield:",
                "text": message
            }
            
            response = requests.post(self.slack_webhook, json=payload, timeout=10)
            return response.status_code == 200
        
        except Exception as e:
            logger.error(f"Error sending Slack notification: {e}")
            return False
    
    def send_telegram_notification(self, message: str) -> bool:
        """إرسال إشعار إلى Telegram"""
        if not self.telegram_bot_token or not self.telegram_chat_id:
            logger.warning("Telegram bot not configured")
            return False
        
        try:
            url = f"https://api.telegram.org/bot{self.telegram_bot_token}/sendMessage"
            payload = {
                'chat_id': self.telegram_chat_id,
                'text': message,
                'parse_mode': 'HTML'
            }
            
            response = requests.post(url, data=payload, timeout=10)
            return response.status_code == 200
        
        except Exception as e:
            logger.error(f"Error sending Telegram notification: {e}")
            return False
    
    def enrich_indicator(self, indicator: str, indicator_type: str) -> dict:
        """إثراء مؤشر باستخدام جميع المصادر المتاحة"""
        results = {}
        
        # VirusTotal
        vt_result = self.check_virustotal(indicator, indicator_type)
        if 'success' in vt_result and vt_result['success']:
            results['virustotal'] = vt_result['data']
        
        # AbuseIPDB (للـ IPs فقط)
        if indicator_type == 'ip':
            abuse_result = self.check_abuseipdb(indicator)
            if 'success' in abuse_result and abuse_result['success']:
                results['abuseipdb'] = abuse_result['data']
        
        return results

# ==================== محاكي الهجمات ====================

class AttackSimulator:
    """محاكي هجمات لتوليد حوادث وهمية"""
    
    ATTACK_SCENARIOS = [
        {
            "name": "Phishing Campaign",
            "title": "حملة تصيد إلكتروني مستهدفة",
            "description": "تم رصد حملة تصيد إلكتروني تستهدف موظفي القسم المالي برسائل تحتوي على روابط خبيثة",
            "severity": "high",
            "source": "email_gateway",
            "iocs": ["phishing-link.com", "fake-login.net"],
            "tags": ["phishing", "email", "social_engineering"]
        },
        {
            "name": "Ransomware Detection",
            "title": "كشف برمجية فدية نشطة",
            "description": "تم اكتشاف نشاط برمجية فدية على خادم الملفات الرئيسي مع محاولة تشفير الملفات",
            "severity": "critical",
            "source": "endpoint_protection",
            "iocs": ["ransomware_hash_abc123", "c2-server.evil.com"],
            "tags": ["ransomware", "malware", "encryption"]
        },
        {
            "name": "Brute Force SSH",
            "title": "هجوم قوة غاشمة على SSH",
            "description": "رصد أكثر من 1000 محاولة دخول فاشلة عبر SSH من عنوان IP خارجي",
            "severity": "medium",
            "source": "firewall",
            "iocs": ["185.220.101.45"],
            "tags": ["bruteforce", "ssh", "unauthorized_access"]
        },
        {
            "name": "Data Exfiltration",
            "title": "محاولة تسريب بيانات حساسة",
            "description": "اكتشاف نقل كميات كبيرة من البيانات الحساسة إلى خادم خارجي غير مصرح به",
            "severity": "critical",
            "source": "dlp",
            "iocs": ["exfil-server.badactor.net", "192.168.1.105"],
            "tags": ["data_exfiltration", "dlp", "insider_threat"]
        },
        {
            "name": "DDoS Attack",
            "title": "هجوم حجب خدمة موزع",
            "description": "تعرض البوابة الإلكترونية الرئيسية لهجوم DDoS بغمر الطلبات",
            "severity": "high",
            "source": "waf",
            "iocs": ["multiple_botnet_ips"],
            "tags": ["ddos", "availability", "web_attack"]
        },
        {
            "name": "Suspicious PowerShell",
            "title": "نشاط PowerShell مشبوه",
            "description": "تنفيذ أوامر PowerShell مشفرة ومشبوهة على محطة عمل إدارية",
            "severity": "high",
            "source": "siem",
            "iocs": ["powershell_encoded_command"],
            "tags": ["powershell", "lateral_movement", "suspicious_activity"]
        },
        {
            "name": "Malicious Domain Access",
            "title": "الوصول إلى نطاق خبيث",
            "description": "محاولة الوصول إلى نطاق معروف باستضافة برمجيات خبيثة",
            "severity": "medium",
            "source": "dns_filter",
            "iocs": ["malware-download.xyz"],
            "tags": ["malicious_domain", "c2", "network"]
        },
        {
            "name": "Privilege Escalation",
            "title": "محاولة رفع صلاحيات",
            "description": "كشف محاولة استغلال ثغرة لرفع الصلاحيات على خادم لينكس",
            "severity": "high",
            "source": "ids",
            "iocs": ["CVE-2024-XXXX", "10.0.0.50"],
            "tags": ["privilege_escalation", "exploitation", "linux"]
        }
    ]
    
    def __init__(self, soar_system):
        self.soar_system = soar_system
    
    def generate_random_incident(self) -> dict:
        """توليد حادث عشوائي من سيناريوهات الهجوم"""
        scenario = random.choice(self.ATTACK_SCENARIOS)
        
        # إضافة بعض التنويع العشوائي
        timestamp = datetime.now() - timedelta(
            hours=random.randint(0, 24),
            minutes=random.randint(0, 59)
        )
        
        incident = {
            "title": scenario["title"],
            "description": scenario["description"],
            "severity": scenario["severity"],
            "source": scenario["source"],
            "iocs": scenario["iocs"],
            "tags": scenario["tags"],
            "timestamp": timestamp.isoformat(),
            "simulated": True
        }
        
        return incident
    
    def run_simulation(self, count: int = 5, delay: float = 2.0) -> List[int]:
        """تشغيل محاكاة لتوليد حوادث متعددة"""
        logger.info(f"بدء محاكاة {count} حوادث هجومية...")
        incident_ids = []
        
        for i in range(count):
            incident_data = self.generate_random_incident()
            incident_id = self.soar_system.create_incident(
                title=incident_data["title"],
                description=incident_data["description"],
                severity=incident_data["severity"],
                source=incident_data["source"],
                iocs=incident_data["iocs"],
                tags=incident_data["tags"]
            )
            
            if incident_id:
                incident_ids.append(incident_id)
                logger.info(f"[محاكاة] تم إنشاء الحادث {incident_id}: {incident_data['title']}")
            
            if i < count - 1:
                time.sleep(delay)
        
        logger.info(f"اكتملت المحاكاة: تم إنشاء {len(incident_ids)} حوادث")
        return incident_ids

# ==================== إدارة الحالات المتقدمة ====================

class CaseManager:
    """إدارة متقدمة لحالات الحوادث"""
    
    def __init__(self, db: DatabaseManager):
        self.db = db
    
    def add_comment(self, incident_id: int, author: str, content: str) -> int:
        """إضافة ملاحظة لحادث"""
        comment_id = self.db.execute_query(
            "INSERT INTO comments (incident_id, author, content) VALUES (?, ?, ?)",
            (incident_id, author, content)
        )
        self.db.log_audit("comment_added", author, f"Incident {incident_id}")
        logger.info(f"تمت إضافة ماملة من {author} للحادث {incident_id}")
        return comment_id
    
    def get_comments(self, incident_id: int) -> List[dict]:
        """الحصول على جميع الملاحظات لحادث معين"""
        rows = self.db.execute_query(
            "SELECT * FROM comments WHERE incident_id = ? ORDER BY created_at DESC",
            (incident_id,),
            fetch=True
        )
        return [dict(row) for row in rows]
    
    def assign_incident(self, incident_id: int, assignee: str, assigner: str = "system") -> bool:
        """تعيين حادث لمحقق"""
        self.db.execute_query(
            "UPDATE incidents SET assigned_to = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (assignee, incident_id)
        )
        self.db.log_audit("incident_assigned", assigner, f"Incident {incident_id} -> {assignee}")
        logger.info(f"تم تعيين الحادث {incident_id} إلى {assignee}")
        return True
    
    def link_incidents(self, parent_id: int, child_id: int, relationship: str = "related") -> bool:
        """ربط حادثين ببعضهما"""
        self.db.execute_query(
            "INSERT INTO related_incidents (parent_id, child_id, relationship_type) VALUES (?, ?, ?)",
            (parent_id, child_id, relationship)
        )
        self.db.log_audit("incidents_linked", "system", f"{parent_id} <-> {child_id}")
        logger.info(f"تم ربط الحادث {parent_id} مع {child_id}")
        return True
    
    def get_related_incidents(self, incident_id: int) -> List[dict]:
        """الحصول على الحوادث المرتبطة"""
        rows = self.db.execute_query(
            """SELECT i.*, r.relationship_type 
               FROM incidents i
               JOIN related_incidents r ON i.id = r.child_id OR i.id = r.parent_id
               WHERE (r.parent_id = ? OR r.child_id = ?) AND i.id != ?
               ORDER BY i.created_at DESC""",
            (incident_id, incident_id, incident_id),
            fetch=True
        )
        return [dict(row) for row in rows]
    
    def get_incident_timeline(self, incident_id: int) -> List[dict]:
        """الحصول على الخط الزمني للحادث (ملاحظات + تغييرات حالة)"""
        comments = self.get_comments(incident_id)
        
        timeline = []
        for comment in comments:
            timeline.append({
                "type": "comment",
                "timestamp": comment["created_at"],
                "author": comment["author"],
                "content": comment["content"]
            })
        
        # يمكن إضافة أحداث أخرى هنا (تغيير الحالة، الإثراء، إلخ)
        timeline.sort(key=lambda x: x["timestamp"], reverse=True)
        
        return timeline

# ==================== التقارير والتصدير ====================

class ReportGenerator:
    """توليد التقارير وتصدير البيانات"""
    
    def __init__(self, db: DatabaseManager):
        self.db = db
    
    def generate_json_report(self, output_file: str = "soar_full_report.json") -> str:
        """توليد تقرير JSON شامل"""
        conn = sqlite3.connect(self.db.db_path)
        conn.row_factory = sqlite3.Row
        
        # الحوادث
        incidents = [dict(row) for row in conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC"
        ).fetchall()]
        
        # الـ Playbooks
        playbooks = [dict(row) for row in conn.execute(
            "SELECT * FROM playbooks"
        ).fetchall()]
        
        # التهديدات
        threats = [dict(row) for row in conn.execute(
            "SELECT * FROM threat_intel"
        ).fetchall()]
        
        # الإحصائيات
        stats = {
            "total_incidents": len(incidents),
            "by_severity": {},
            "by_status": {},
            "playbook_executions": sum(p.get('execution_count', 0) for p in playbooks)
        }
        
        for inc in incidents:
            sev = inc.get('severity', 'unknown')
            status = inc.get('status', 'unknown')
            stats["by_severity"][sev] = stats["by_severity"].get(sev, 0) + 1
            stats["by_status"][status] = stats["by_status"].get(status, 0) + 1
        
        report = {
            "generated_at": datetime.now().isoformat(),
            "statistics": stats,
            "incidents": incidents,
            "playbooks": playbooks,
            "threat_intelligence": threats
        }
        
        conn.close()
        
        with open(output_file, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        logger.info(f"تم توليد التقرير الشامل: {output_file}")
        return output_file
    
    def generate_csv_report(self, output_file: str = "incidents_report.csv") -> str:
        """تصدير الحوادث إلى CSV"""
        conn = sqlite3.connect(self.db.db_path)
        conn.row_factory = sqlite3.Row
        
        incidents = conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC"
        ).fetchall()
        
        conn.close()
        
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            if incidents:
                writer = csv.DictWriter(f, fieldnames=incidents[0].keys())
                writer.writeheader()
                writer.writerows([dict(row) for row in incidents])
        
        logger.info(f"تم تصدير الحوادث إلى CSV: {output_file}")
        return output_file
    
    def get_dashboard_data(self) -> dict:
        """الحصول على بيانات لوحة التحكم"""
        conn = sqlite3.connect(self.db.db_path)
        conn.row_factory = sqlite3.Row
        
        # إجمالي الحوادث
        total = conn.execute("SELECT COUNT(*) as count FROM incidents").fetchone()["count"]
        
        # حسب الشدة
        severity_counts = {}
        for row in conn.execute("SELECT severity, COUNT(*) as count FROM incidents GROUP BY severity"):
            severity_counts[row["severity"]] = row["count"]
        
        # حسب الحالة
        status_counts = {}
        for row in conn.execute("SELECT status, COUNT(*) as count FROM incidents GROUP BY status"):
            status_counts[row["status"]] = row["count"]
        
        # آخر 10 حوادث
        recent = [dict(row) for row in conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC LIMIT 10"
        ).fetchall()]
        
        # إحصائيات الـ Playbooks
        playbook_stats = [dict(row) for row in conn.execute(
            "SELECT name, execution_count, success_rate FROM playbooks ORDER BY execution_count DESC"
        ).fetchall()]
        
        # حوادث اليوم
        today = datetime.now().strftime('%Y-%m-%d')
        today_count = conn.execute(
            "SELECT COUNT(*) as count FROM incidents WHERE DATE(created_at) = ?",
            (today,)
        ).fetchone()["count"]
        
        conn.close()
        
        return {
            "total_incidents": total,
            "today_incidents": today_count,
            "by_severity": severity_counts,
            "by_status": status_counts,
            "recent_incidents": recent,
            "playbook_stats": playbook_stats
        }

# ==================== نظام SOAR الرئيسي ====================

@dataclass
class Incident:
    """تمثيل الحادث"""
    id: Optional[int] = None
    title: str = ""
    description: str = ""
    severity: str = "medium"
    status: str = "new"
    source: str = ""
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    assigned_to: Optional[str] = None
    enrichment_data: dict = field(default_factory=dict)
    iocs: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    comments: List[dict] = field(default_factory=list)
    related_incidents: List[dict] = field(default_factory=list)

class SOARSystem:
    """نظام SOAR الرئيسي"""
    
    def __init__(self, config_file: str = "soar_config.yaml"):
        self.config = self.load_config(config_file)
        self.db = DatabaseManager()
        self.rule_engine = RuleEngine()
        self.integrations = ExternalIntegrations(self.config.get('integrations', {}))
        self.case_manager = CaseManager(self.db)
        self.report_generator = ReportGenerator(self.db)
        self.attack_simulator = AttackSimulator(self)
        self.playbooks = {}
        self.incidents: Dict[int, Incident] = {}
        
        self.load_playbooks_from_db()
        logger.info("تم تهيئة نظام SOAR المتقدم بنجاح")
    
    def load_config(self, config_file: str) -> dict:
        """تحميل ملف التكوين"""
        if os.path.exists(config_file):
            with open(config_file, 'r', encoding='utf-8') as f:
                if config_file.endswith('.yaml') or config_file.endswith('.yml'):
                    return yaml.safe_load(f) or {}
                else:
                    return json.load(f)
        return {}
    
    def create_incident(self, title: str, description: str, severity: str = "medium",
                       source: str = "", iocs: List[str] = None, 
                       tags: List[str] = None) -> Optional[int]:
        """إنشاء حادث جديد"""
        iocs = iocs or []
        tags = tags or []
        
        incident_id = self.db.execute_query(
            """INSERT INTO incidents 
               (title, description, severity, status, source, iocs, tags) 
               VALUES (?, ?, ?, 'new', ?, ?, ?)""",
            (title, description, severity, source, 
             json.dumps(iocs), json.dumps(tags))
        )
        
        if incident_id:
            incident = Incident(
                id=incident_id,
                title=title,
                description=description,
                severity=severity,
                source=source,
                iocs=iocs,
                tags=tags
            )
            self.incidents[incident_id] = incident
            
            self.db.log_audit("incident_created", "system", f"Incident {incident_id}: {title}")
            logger.info(f"تم إنشاء الحادث {incident_id}: {title}")
            
            # تشغيل الإثراء التلقائي
            threading.Thread(target=self.auto_enrich, args=(incident_id,)).start()
            
            # تقييم القواعد وتشغيل الـ Playbooks
            threading.Thread(target=self.evaluate_and_execute, args=(incident_id,)).start()
        
        return incident_id
    
    def auto_enrich(self, incident_id: int):
        """الإثراء التلقائي للحادث"""
        incident = self.get_incident(incident_id)
        if not incident:
            return
        
        enrichment_results = {}
        
        for ioc in incident.iocs:
            ioc_type = self.detect_ioc_type(ioc)
            if ioc_type:
                result = self.integrations.enrich_indicator(ioc, ioc_type)
                if result:
                    enrichment_results[ioc] = result
        
        if enrichment_results:
            # تحديث الحادث ببيانات الإثراء
            self.db.execute_query(
                "UPDATE incidents SET enrichment_data = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                (json.dumps(enrichment_results), incident_id)
            )
            incident.enrichment_data = enrichment_results
            logger.info(f"تم إثراء الحادث {incident_id} بـ {len(enrichment_results)} مصادر")
    
    def detect_ioc_type(self, ioc: str) -> Optional[str]:
        """تحديد نوع المؤشر"""
        if len(ioc) in [32, 40, 64] and all(c in '0123456789abcdefABCDEF' for c in ioc):
            return 'hash'
        elif '.' in ioc and any(ioc.endswith(tld) for tld in ['.com', '.net', '.org', '.xyz', '.io']):
            return 'domain'
        elif ioc.count('.') == 3 and all(p.isdigit() for p in ioc.split('.')):
            return 'ip'
        return None
    
    def evaluate_and_execute(self, incident_id: int):
        """تقييم القواعد وتنفيذ الـ Playbooks"""
        incident = self.get_incident(incident_id)
        if not incident:
            return
        
        incident_dict = {
            "id": incident.id,
            "title": incident.title,
            "description": incident.description,
            "severity": incident.severity,
            "source": incident.source,
            "tags": incident.tags
        }
        
        matched_rules = self.rule_engine.evaluate(incident_dict)
        
        for rule in matched_rules:
            playbook_name = rule.get('name')
            if playbook_name in self.playbooks:
                self.execute_playbook(playbook_name, incident_id)
            else:
                # تنفيذ الإجراءات مباشرة
                actions = rule.get('actions', [])
                for action in actions:
                    self.execute_action(action, incident_id)
    
    def register_playbook(self, name: str, description: str, 
                         conditions: dict, actions: List[Callable]):
        """تسجيل Playbook جديد"""
        self.playbooks[name] = {
            "description": description,
            "conditions": conditions,
            "actions": actions,
            "execution_count": 0,
            "success_count": 0
        }
        
        # حفظ في قاعدة البيانات
        self.db.execute_query(
            """INSERT OR REPLACE INTO playbooks 
               (name, description, rules, actions, enabled) 
               VALUES (?, ?, ?, ?, 1)""",
            (name, description, json.dumps(conditions), json.dumps([a.__name__ for a in actions]))
        )
        
        logger.info(f"تم تسجيل Playbook: {name}")
    
    def execute_playbook(self, name: str, incident_id: int) -> bool:
        """تنفيذ Playbook على حادث"""
        if name not in self.playbooks:
            logger.warning(f"Playbook غير موجود: {name}")
            return False
        
        playbook = self.playbooks[name]
        incident = self.get_incident(incident_id)
        
        if not incident:
            return False
        
        logger.info(f"بدء تنفيذ Playbook '{name}' على الحادث {incident_id}")
        
        success = True
        for action in playbook["actions"]:
            try:
                action(incident_id)
            except Exception as e:
                logger.error(f"فشل الإجراء {action.__name__}: {e}")
                success = False
        
        # تحديث الإحصائيات
        playbook["execution_count"] += 1
        if success:
            playbook["success_count"] += 1
        
        self.db.execute_query(
            """UPDATE playbooks 
               SET execution_count = execution_count + 1, 
                   last_executed = CURRENT_TIMESTAMP,
                   success_rate = ?
               WHERE name = ?""",
            ((playbook["success_count"] / playbook["execution_count"]) * 100, name)
        )
        
        self.db.log_audit("playbook_executed", "system", f"{name} on Incident {incident_id}")
        
        return success
    
    def execute_action(self, action_name: str, incident_id: int):
        """تنفيذ إجراء أمني"""
        incident = self.get_incident(incident_id)
        if not incident:
            return
        
        logger.info(f"تنفيذ الإجراء '{action_name}' على الحادث {incident_id}")
        
        # إجراءات محاكاة (يمكن استبدالها بتكاملات حقيقية)
        if action_name == "isolate_endpoint":
            logger.info(f"[إجراء] عزل نقطة النهاية المصابة للحادث {incident_id}")
        
        elif action_name == "block_ip":
            for ioc in incident.iocs:
                if self.detect_ioc_type(ioc) == 'ip':
                    logger.info(f"[إجراء] حظر IP: {ioc}")
        
        elif action_name == "block_url":
            for ioc in incident.iocs:
                if self.detect_ioc_type(ioc) in ['domain', 'url']:
                    logger.info(f"[إجراء] حظر النطاق: {ioc}")
        
        elif action_name == "notify_soc":
            message = f"🚨 تنبيه أمني: {incident.title}\nالشدة: {incident.severity.upper()}"
            self.integrations.send_slack_notification(message)
            self.integrations.send_telegram_notification(message)
        
        elif action_name == "collect_forensics":
            logger.info(f"[إجراء] جمع الأدلة الجنائية للحادث {incident_id}")
        
        elif action_name == "reset_credentials":
            logger.info(f"[إجراء] إعادة تعيين بيانات الاعتماد المتأثرة")
        
        elif action_name == "notify_management":
            message = f"⚠️ حادث أمني حرج: {incident.title}\nيتطلب انتباه الإدارة"
            self.integrations.send_slack_notification(message, channel="#management")
        
        self.db.log_audit("action_executed", "system", f"{action_name} on Incident {incident_id}")
    
    def get_incident(self, incident_id: int) -> Optional[Incident]:
        """الحصول على تفاصيل الحادث"""
        row = self.db.execute_query(
            "SELECT * FROM incidents WHERE id = ?",
            (incident_id,),
            fetch=True
        )
        
        if not row:
            return None
        
        row = dict(row[0])
        return Incident(
            id=row["id"],
            title=row["title"],
            description=row["description"],
            severity=row["severity"],
            status=row["status"],
            source=row["source"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            assigned_to=row.get("assigned_to"),
            enrichment_data=json.loads(row.get("enrichment_data") or "{}"),
            iocs=json.loads(row.get("iocs") or "[]"),
            tags=json.loads(row.get("tags") or "[]")
        )
    
    def update_incident_status(self, incident_id: int, new_status: str) -> bool:
        """تحديث حالة الحادث"""
        valid_statuses = [s.value for s in IncidentStatus]
        if new_status not in valid_statuses:
            logger.warning(f"حالة غير صالحة: {new_status}")
            return False
        
        self.db.execute_query(
            "UPDATE incidents SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
            (new_status, incident_id)
        )
        
        self.db.log_audit("status_updated", "system", f"Incident {incident_id} -> {new_status}")
        logger.info(f"تم تحديث حالة الحادث {incident_id} إلى {new_status}")
        return True
    
    def load_playbooks_from_db(self):
        """تحميل الـ Playbooks من قاعدة البيانات"""
        rows = self.db.execute_query(
            "SELECT * FROM playbooks WHERE enabled = 1",
            fetch=True
        )
        
        for row in rows:
            logger.info(f"تم تحميل Playbook من قاعدة البيانات: {row['name']}")
    
    def get_all_incidents(self) -> List[Incident]:
        """الحصول على جميع الحوادث"""
        rows = self.db.execute_query(
            "SELECT * FROM incidents ORDER BY created_at DESC",
            fetch=True
        )
        
        incidents = []
        for row in rows:
            row = dict(row)
            incidents.append(Incident(
                id=row["id"],
                title=row["title"],
                description=row["description"],
                severity=row["severity"],
                status=row["status"],
                source=row["source"],
                created_at=row["created_at"],
                updated_at=row["updated_at"],
                assigned_to=row.get("assigned_to"),
                enrichment_data=json.loads(row.get("enrichment_data") or "{}"),
                iocs=json.loads(row.get("iocs") or "[]"),
                tags=json.loads(row.get("tags") or "[]")
            ))
        
        return incidents
    
    def get_statistics(self) -> dict:
        """الحصول على إحصائيات النظام"""
        incidents = self.get_all_incidents()
        
        stats = {
            "total_incidents": len(incidents),
            "by_severity": {},
            "by_status": {},
            "by_source": {},
            "playbooks_registered": len(self.playbooks),
            "threat_intel_indicators": 0
        }
        
        for inc in incidents:
            stats["by_severity"][inc.severity] = stats["by_severity"].get(inc.severity, 0) + 1
            stats["by_status"][inc.status] = stats["by_status"].get(inc.status, 0) + 1
            stats["by_source"][inc.source] = stats["by_source"].get(inc.source, 0) + 1
        
        return stats

# ==================== واجهة Flask الرسومية ====================

def create_web_interface(soar_system: SOARSystem):
    """إنشاء واجهة ويب باستخدام Flask"""
    app = Flask(__name__)
    
    HTML_TEMPLATE = '''
    <!DOCTYPE html>
    <html lang="ar" dir="rtl">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>نظام SOAR المتقدم</title>
        <script src="https://cdn.tailwindcss.com"></script>
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <style>
            @import url('https://fonts.googleapis.com/css2?family=Tajawal:wght@400;500;700&display=swap');
            body { font-family: 'Tajawal', sans-serif; }
        </style>
    </head>
    <body class="bg-gray-100">
        <nav class="bg-blue-900 text-white p-4 shadow-lg">
            <div class="container mx-auto flex justify-between items-center">
                <h1 class="text-2xl font-bold">🛡️ نظام SOAR المتقدم</h1>
                <div class="space-x-4 space-x-reverse">
                    <a href="/" class="hover:text-blue-300">الرئيسية</a>
                    <a href="/incidents" class="hover:text-blue-300">الحوادث</a>
                    <a href="/simulate" class="hover:text-blue-300">محاكاة الهجمات</a>
                    <a href="/reports" class="hover:text-blue-300">التقارير</a>
                </div>
            </div>
        </nav>
        
        <div class="container mx-auto p-6">
            {% block content %}{% endblock %}
        </div>
        
        <footer class="bg-gray-800 text-white text-center p-4 mt-8">
            <p>نظام SOAR المتقدم - أتمتة الاستجابة للحوادث الأمنية</p>
        </footer>
    </body>
    </html>
    '''
    
    DASHBOARD_TEMPLATE = '''
    {% extends "base" %}
    {% block content %}
    <div class="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
        <div class="bg-white p-6 rounded-lg shadow-md">
            <h3 class="text-gray-500 text-sm">إجمالي الحوادث</h3>
            <p class="text-3xl font-bold text-blue-600">{{ stats.total_incidents }}</p>
        </div>
        <div class="bg-white p-6 rounded-lg shadow-md">
            <h3 class="text-gray-500 text-sm">حوادث اليوم</h3>
            <p class="text-3xl font-bold text-green-600">{{ stats.today_incidents }}</p>
        </div>
        <div class="bg-white p-6 rounded-lg shadow-md">
            <h3 class="text-gray-500 text-sm">حوادث حرجة</h3>
            <p class="text-3xl font-bold text-red-600">{{ stats.by_severity.get('critical', 0) }}</p>
        </div>
        <div class="bg-white p-6 rounded-lg shadow-md">
            <h3 class="text-gray-500 text-sm">قيد التحقيق</h3>
            <p class="text-3xl font-bold text-yellow-600">{{ stats.by_status.get('investigating', 0) }}</p>
        </div>
    </div>
    
    <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-8">
        <div class="bg-white p-6 rounded-lg shadow-md">
            <h3 class="text-xl font-bold mb-4">الحوادث حسب الشدة</h3>
            <canvas id="severityChart"></canvas>
        </div>
        <div class="bg-white p-6 rounded-lg shadow-md">
            <h3 class="text-xl font-bold mb-4">الحوادث حسب الحالة</h3>
            <canvas id="statusChart"></canvas>
        </div>
    </div>
    
    <div class="bg-white p-6 rounded-lg shadow-md">
        <h3 class="text-xl font-bold mb-4">آخر الحوادث</h3>
        <div class="overflow-x-auto">
            <table class="min-w-full">
                <thead class="bg-gray-50">
                    <tr>
                        <th class="px-4 py-2 text-right">ID</th>
                        <th class="px-4 py-2 text-right">العنوان</th>
                        <th class="px-4 py-2 text-right">الشدة</th>
                        <th class="px-4 py-2 text-right">الحالة</th>
                        <th class="px-4 py-2 text-right">المصدر</th>
                        <th class="px-4 py-2 text-right">التاريخ</th>
                    </tr>
                </thead>
                <tbody>
                    {% for incident in stats.recent_incidents %}
                    <tr class="border-t hover:bg-gray-50">
                        <td class="px-4 py-2">{{ incident.id }}</td>
                        <td class="px-4 py-2">{{ incident.title }}</td>
                        <td class="px-4 py-2">
                            <span class="px-2 py-1 rounded text-xs text-white
                                {% if incident.severity == 'critical' %}bg-red-600
                                {% elif incident.severity == 'high' %}bg-orange-600
                                {% elif incident.severity == 'medium' %}bg-yellow-600
                                {% else %}bg-green-600{% endif %}">
                                {{ incident.severity }}
                            </span>
                        </td>
                        <td class="px-4 py-2">{{ incident.status }}</td>
                        <td class="px-4 py-2">{{ incident.source }}</td>
                        <td class="px-4 py-2">{{ incident.created_at[:10] }}</td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
    </div>
    
    <script>
        const severityData = {{ stats.by_severity | tojson }};
        const statusData = {{ stats.by_status | tojson }};
        
        new Chart(document.getElementById('severityChart'), {
            type: 'doughnut',
            data: {
                labels: Object.keys(severityData),
                datasets: [{
                    data: Object.values(severityData),
                    backgroundColor: ['#22c55e', '#eab308', '#f97316', '#ef4444']
                }]
            }
        });
        
        new Chart(document.getElementById('statusChart'), {
            type: 'pie',
            data: {
                labels: Object.keys(statusData),
                datasets: [{
                    data: Object.values(statusData),
                    backgroundColor: ['#3b82f6', '#8b5cf6', '#06b6d4', '#22c55e', '#eab308', '#ef4444']
                }]
            }
        });
    </script>
    {% endblock %}
    '''
    
    @app.route('/')
    def dashboard():
        stats = soar_system.report_generator.get_dashboard_data()
        return render_template_string(
            DASHBOARD_TEMPLATE.replace('{% extends "base" %}', HTML_TEMPLATE),
            stats=stats
        )
    
    @app.route('/incidents')
    def incidents_list():
        incidents = soar_system.get_all_incidents()
        return render_template_string('''
        ''' + HTML_TEMPLATE + '''
        <h2 class="text-2xl font-bold mb-6">📋 قائمة الحوادث</h2>
        <div class="bg-white rounded-lg shadow-md overflow-hidden">
            <table class="min-w-full">
                <thead class="bg-gray-50">
                    <tr>
                        <th class="px-4 py-3 text-right">ID</th>
                        <th class="px-4 py-3 text-right">العنوان</th>
                        <th class="px-4 py-3 text-right">الشدة</th>
                        <th class="px-4 py-3 text-right">الحالة</th>
                        <th class="px-4 py-3 text-right">المُعيّن إليه</th>
                        <th class="px-4 py-3 text-right">الإجراءات</th>
                    </tr>
                </thead>
                <tbody>
                    {% for incident in incidents %}
                    <tr class="border-t hover:bg-gray-50">
                        <td class="px-4 py-3">{{ incident.id }}</td>
                        <td class="px-4 py-3">{{ incident.title }}</td>
                        <td class="px-4 py-3">
                            <span class="px-2 py-1 rounded text-xs text-white
                                {% if incident.severity == 'critical' %}bg-red-600
                                {% elif incident.severity == 'high' %}bg-orange-600
                                {% elif incident.severity == 'medium' %}bg-yellow-600
                                {% else %}bg-green-600{% endif %}">
                                {{ incident.severity }}
                            </span>
                        </td>
                        <td class="px-4 py-3">{{ incident.status }}</td>
                        <td class="px-4 py-3">{{ incident.assigned_to or 'غير مُعيّن' }}</td>
                        <td class="px-4 py-3">
                            <a href="/incident/{{ incident.id }}" class="text-blue-600 hover:underline">عرض</a>
                        </td>
                    </tr>
                    {% endfor %}
                </tbody>
            </table>
        </div>
        ''', incidents=incidents)
    
    @app.route('/incident/<int:incident_id>')
    def incident_detail(incident_id):
        incident = soar_system.get_incident(incident_id)
        if not incident:
            return "الحادث غير موجود", 404
        
        comments = soar_system.case_manager.get_comments(incident_id)
        related = soar_system.case_manager.get_related_incidents(incident_id)
        
        return render_template_string('''
        ''' + HTML_TEMPLATE + '''
        <div class="mb-6">
            <a href="/incidents" class="text-blue-600 hover:underline">← العودة للقائمة</a>
        </div>
        
        <div class="bg-white rounded-lg shadow-md p-6 mb-6">
            <h2 class="text-2xl font-bold mb-4">{{ incident.title }}</h2>
            <div class="grid grid-cols-2 gap-4 mb-4">
                <div>
                    <p class="text-gray-500 text-sm">الشدة</p>
                    <span class="px-3 py-1 rounded text-white
                        {% if incident.severity == 'critical' %}bg-red-600
                        {% elif incident.severity == 'high' %}bg-orange-600
                        {% elif incident.severity == 'medium' %}bg-yellow-600
                        {% else %}bg-green-600{% endif %}">
                        {{ incident.severity }}
                    </span>
                </div>
                <div>
                    <p class="text-gray-500 text-sm">الحالة</p>
                    <p>{{ incident.status }}</p>
                </div>
                <div>
                    <p class="text-gray-500 text-sm">المصدر</p>
                    <p>{{ incident.source }}</p>
                </div>
                <div>
                    <p class="text-gray-500 text-sm">المُعيّن إليه</p>
                    <p>{{ incident.assigned_to or 'غير مُعيّن' }}</p>
                </div>
            </div>
            
            <div class="mb-4">
                <p class="text-gray-500 text-sm">الوصف</p>
                <p class="mt-1">{{ incident.description }}</p>
            </div>
            
            {% if incident.iocs %}
            <div class="mb-4">
                <p class="text-gray-500 text-sm">المؤشرات (IOCs)</p>
                <div class="flex flex-wrap gap-2 mt-1">
                    {% for ioc in incident.iocs %}
                    <span class="px-2 py-1 bg-gray-100 rounded text-sm">{{ ioc }}</span>
                    {% endfor %}
                </div>
            </div>
            {% endif %}
            
            {% if incident.tags %}
            <div class="mb-4">
                <p class="text-gray-500 text-sm">الوسوم</p>
                <div class="flex flex-wrap gap-2 mt-1">
                    {% for tag in incident.tags %}
                    <span class="px-2 py-1 bg-blue-100 text-blue-800 rounded text-sm">{{ tag }}</span>
                    {% endfor %}
                </div>
            </div>
            {% endif %}
            
            {% if incident.enrichment_data %}
            <div class="mb-4">
                <p class="text-gray-500 text-sm">بيانات الإثراء</p>
                <pre class="bg-gray-50 p-3 rounded mt-1 overflow-auto text-xs">{{ incident.enrichment_data | tojson(indent=2) }}</pre>
            </div>
            {% endif %}
        </div>
        
        <div class="bg-white rounded-lg shadow-md p-6 mb-6">
            <h3 class="text-xl font-bold mb-4">💬 الملاحظات</h3>
            {% for comment in comments %}
            <div class="border-b pb-3 mb-3">
                <p class="font-bold">{{ comment.author }}</p>
                <p class="text-gray-600">{{ comment.content }}</p>
                <p class="text-xs text-gray-400">{{ comment.created_at }}</p>
            </div>
            {% endfor %}
            
            <form method="POST" action="/incident/{{ incident.id }}/comment" class="mt-4">
                <textarea name="content" class="w-full border rounded p-2" rows="3" placeholder="أضف ملاحظة..."></textarea>
                <input type="hidden" name="author" value="analyst">
                <button type="submit" class="mt-2 px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700">إضافة ملاحظة</button>
            </form>
        </div>
        ''', incident=incident, comments=comments, related=related)
    
    @app.route('/incident/<int:incident_id>/comment', methods=['POST'])
    def add_comment(incident_id):
        content = request.form.get('content')
        author = request.form.get('author', 'analyst')
        
        if content:
            soar_system.case_manager.add_comment(incident_id, author, content)
        
        return redirect(url_for('incident_detail', incident_id=incident_id))
    
    @app.route('/simulate')
    def simulate():
        return render_template_string('''
        ''' + HTML_TEMPLATE + '''
        <h2 class="text-2xl font-bold mb-6">🎯 محاكاة الهجمات</h2>
        <div class="bg-white rounded-lg shadow-md p-6">
            <p class="mb-4">قم بتوليد حوادث وهمية لاختبار نظام SOAR وقياس كفاءة الـ Playbooks</p>
            
            <form method="POST" action="/simulate/run" class="mb-6">
                <label class="block mb-2">عدد الحوادث:</label>
                <input type="number" name="count" value="5" min="1" max="20" 
                       class="border rounded px-3 py-2 w-32">
                <button type="submit" class="ml-4 px-4 py-2 bg-red-600 text-white rounded hover:bg-red-700">
                    🚀 بدء المحاكاة
                </button>
            </form>
            
            <div class="bg-gray-50 p-4 rounded">
                <h3 class="font-bold mb-2">سيناريوهات الهجوم المتاحة:</h3>
                <ul class="list-disc list-inside space-y-1 text-gray-600">
                    <li>حملة تصيد إلكتروني مستهدفة</li>
                    <li>كشف برمجية فدية نشطة</li>
                    <li>هجوم قوة غاشمة على SSH</li>
                    <li>محاولة تسريب بيانات حساسة</li>
                    <li>هجوم حجب خدمة موزع</li>
                    <li>نشاط PowerShell مشبوه</li>
                    <li>الوصول إلى نطاق خبيث</li>
                    <li>محاولة رفع صلاحيات</li>
                </ul>
            </div>
        </div>
        ''')
    
    @app.route('/simulate/run', methods=['POST'])
    def run_simulation():
        count = int(request.form.get('count', 5))
        incident_ids = soar_system.attack_simulator.run_simulation(count=count, delay=0.5)
        
        return render_template_string('''
        ''' + HTML_TEMPLATE + '''
        <h2 class="text-2xl font-bold mb-6">✅ نتائج المحاكاة</h2>
        <div class="bg-white rounded-lg shadow-md p-6">
            <p class="mb-4">تم بنجاح توليد {{ count }} حوادث:</p>
            <ul class="list-disc list-inside space-y-1">
                {% for id in incident_ids %}
                <li>حادث #{{ id }} - <a href="/incident/{{ id }}" class="text-blue-600 hover:underline">عرض التفاصيل</a></li>
                {% endfor %}
            </ul>
            <a href="/incidents" class="mt-4 inline-block px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700">
                عرض جميع الحوادث
            </a>
        </div>
        ''', count=count, incident_ids=incident_ids)
    
    @app.route('/reports')
    def reports():
        return render_template_string('''
        ''' + HTML_TEMPLATE + '''
        <h2 class="text-2xl font-bold mb-6">📊 التقارير</h2>
        <div class="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div class="bg-white rounded-lg shadow-md p-6">
                <h3 class="text-xl font-bold mb-2">تقرير JSON شامل</h3>
                <p class="text-gray-600 mb-4">تقرير مفصل يحتوي على جميع الحوادث والـ Playbooks والإحصائيات</p>
                <a href="/api/report/json" class="px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700">
                    📥 تنزيل JSON
                </a>
            </div>
            
            <div class="bg-white rounded-lg shadow-md p-6">
                <h3 class="text-xl font-bold mb-2">تصدير CSV</h3>
                <p class="text-gray-600 mb-4">تصدير جميع الحوادث إلى ملف CSV للتحليل في Excel</p>
                <a href="/api/report/csv" class="px-4 py-2 bg-green-600 text-white rounded hover:bg-green-700">
                    📥 تنزيل CSV
                </a>
            </div>
            
            <div class="bg-white rounded-lg shadow-md p-6">
                <h3 class="text-xl font-bold mb-2">API Statistics</h3>
                <p class="text-gray-600 mb-4">الحصول على إحصائيات النظام بصيغة JSON</p>
                <a href="/api/stats" class="px-4 py-2 bg-purple-600 text-white rounded hover:bg-purple-700">
                    📊 عرض الإحصائيات
                </a>
            </div>
        </div>
        ''')
    
    @app.route('/api/report/json')
    def api_report_json():
        filename = soar_system.report_generator.generate_json_report()
        return send_file(filename, as_attachment=True)
    
    @app.route('/api/report/csv')
    def api_report_csv():
        filename = soar_system.report_generator.generate_csv_report()
        return send_file(filename, as_attachment=True)
    
    @app.route('/api/stats')
    def api_stats():
        stats = soar_system.get_statistics()
        return jsonify(stats)
    
    return app

# ==================== الدالة الرئيسية ====================

def main():
    """الدالة الرئيسية لتشغيل النظام"""
    print("=" * 60)
    print("🛡️  نظام SOAR المتقدم - أتمتة الاستجابة للحوادث الأمنية")
    print("=" * 60)
    
    # تهيئة النظام
    soar = SOARSystem()
    
    # تسجيل بعض الـ Playbooks الافتراضية
    def action_isolate(incident_id):
        soar.execute_action("isolate_endpoint", incident_id)
    
    def action_notify(incident_id):
        soar.execute_action("notify_soc", incident_id)
    
    def action_block(incident_id):
        soar.execute_action("block_ip", incident_id)
    
    soar.register_playbook(
        name="Phishing Response",
        description="الاستجابة لحوادث التصيد",
        conditions={"severity": ["high", "critical"], "tags": ["phishing"]},
        actions=[action_isolate, action_block, action_notify]
    )
    
    soar.register_playbook(
        name="Malware Containment",
        description="احتواء البرمجيات الخبيثة",
        conditions={"severity": ["critical"], "tags": ["malware", "ransomware"]},
        actions=[action_isolate, action_notify]
    )
    
    print("\n✅ تم تهيئة النظام بنجاح")
    print(f"📊 عدد الحوادث الحالية: {len(soar.get_all_incidents())}")
    print(f"📚 عدد الـ Playbooks المسجلة: {len(soar.playbooks)}")
    
    # تشغيل واجهة الويب
    print("\n🌐 جاري تشغيل واجهة الويب على http://localhost:5000")
    print("اضغط Ctrl+C لإيقاف الخادم")
    
    app = create_web_interface(soar)
    app.run(host='0.0.0.0', port=5000, debug=False)

if __name__ == "__main__":
    main()
