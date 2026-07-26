#!/usr/bin/env python3
"""
SOAR System - Security Orchestration, Automation and Response
نظام أتمتة الاستجابة للحوادث الأمنية
الإصدار المطور 2.0 - ميزات متقدمة
"""

import json
import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Callable
from enum import Enum
import hashlib
import re
import time
import sqlite3
from dataclasses import dataclass, asdict
from abc import ABC, abstractmethod
import threading
import queue

# إعداد سجل الأحداث
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('soar_system.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class ThreatIntelligence:
    """نظام التهديدات الاستخباراتي"""
    
    def __init__(self):
        self.ioc_database = {
            "malicious_ips": set(),
            "malicious_domains": set(),
            "malicious_hashes": set(),
            "attack_patterns": {}
        }
        self.load_threat_feeds()
    
    def load_threat_feeds(self):
        """تحميل موجزات التهديدات"""
        # بيانات تجريبية - في الواقع يتم تحميلها من مصادر خارجية
        self.ioc_database["malicious_ips"].update([
            "192.168.1.100", "10.0.0.50", "203.0.113.100",
            "198.51.100.50", "192.0.2.100"
        ])
        self.ioc_database["malicious_domains"].update([
            "malware.com", "phishing-site.net", "evil-domain.org"
        ])
        logger.info("تم تحميل موجزات التهديدات")
    
    def check_ioc(self, indicator: str, indicator_type: str) -> Dict:
        """التحقق من مؤشر اختراق"""
        is_malicious = False
        confidence = 0
        threat_info = None
        
        if indicator_type == "ip":
            if indicator in self.ioc_database["malicious_ips"]:
                is_malicious = True
                confidence = 85
                threat_info = {"type": "known_malicious_ip", "category": "C2/Attack"}
        elif indicator_type == "domain":
            if indicator in self.ioc_database["malicious_domains"]:
                is_malicious = True
                confidence = 90
                threat_info = {"type": "known_malicious_domain", "category": "Phishing/Malware"}
        elif indicator_type == "hash":
            if indicator in self.ioc_database["malicious_hashes"]:
                is_malicious = True
                confidence = 95
                threat_info = {"type": "known_malware_hash", "category": "Malware"}
        
        return {
            "indicator": indicator,
            "type": indicator_type,
            "is_malicious": is_malicious,
            "confidence": confidence,
            "threat_info": threat_info,
            "checked_at": datetime.now().isoformat()
        }
    
    def add_ioc(self, indicator: str, indicator_type: str, threat_info: Dict = None):
        """إضافة مؤشر اختراق جديد"""
        if indicator_type == "ip":
            self.ioc_database["malicious_ips"].add(indicator)
        elif indicator_type == "domain":
            self.ioc_database["malicious_domains"].add(indicator)
        elif indicator_type == "hash":
            self.ioc_database["malicious_hashes"].add(indicator)
        
        if threat_info:
            self.ioc_database["attack_patterns"][indicator] = threat_info
        
        logger.info(f"تم إضافة مؤشر اختراق: {indicator} ({indicator_type})")
    
    def get_statistics(self) -> Dict:
        """الحصول على إحصائيات التهديدات"""
        return {
            "total_malicious_ips": len(self.ioc_database["malicious_ips"]),
            "total_malicious_domains": len(self.ioc_database["malicious_domains"]),
            "total_malicious_hashes": len(self.ioc_database["malicious_hashes"]),
            "total_attack_patterns": len(self.ioc_database["attack_patterns"])
        }


@dataclass
class EnrichmentData:
    """بيانات إثراء الحادث"""
    geo_location: Optional[str] = None
    owner: Optional[str] = None
    reputation_score: int = 0
    related_incidents: List[str] = None
    threat_actor: Optional[str] = None
    campaign: Optional[str] = None
    
    def to_dict(self) -> Dict:
        return asdict(self)


class IncidentEnricher:
    """محرك إثراء الحوادث"""
    
    def __init__(self, threat_intel: ThreatIntelligence):
        self.threat_intel = threat_intel
        self.enrichment_cache = {}
    
    def enrich_incident(self, incident: 'Incident') -> EnrichmentData:
        """إثراء الحادث بمعلومات إضافية"""
        enrichment = EnrichmentData(related_incidents=[])
        
        # استخراج المؤشرات من وصف الحادث
        indicators = self._extract_indicators(incident.description)
        
        # التحقق من كل مؤشر
        for indicator, ind_type in indicators:
            result = self.threat_intel.check_ioc(indicator, ind_type)
            
            if result["is_malicious"]:
                enrichment.reputation_score -= result["confidence"]
                if result["threat_info"]:
                    enrichment.threat_actor = result["threat_info"].get("category", "Unknown")
            
            # محاكاة معلومات جغرافية
            if ind_type == "ip":
                enrichment.geo_location = self._mock_geo_lookup(indicator)
                enrichment.owner = self._mock_owner_lookup(indicator)
        
        # البحث عن حوادث ذات صلة
        enrichment.related_incidents = self._find_related_incidents(incident)
        
        return enrichment
    
    def _extract_indicators(self, text: str) -> List[tuple]:
        """استخراج المؤشرات من النص"""
        indicators = []
        
        # استخراج عناوين IP
        ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
        for ip in re.findall(ip_pattern, text):
            indicators.append((ip, "ip"))
        
        # استخراج نطاقات
        domain_pattern = r'\b[a-zA-Z0-9.-]+\.(com|net|org|io|co|info)\b'
        for domain in re.findall(domain_pattern, text):
            indicators.append((domain[0] if isinstance(domain, tuple) else domain, "domain"))
        
        return indicators
    
    def _mock_geo_lookup(self, ip: str) -> str:
        """محاكاة البحث الجغرافي"""
        # في النظام الحقيقي، يتم استخدام API حقيقي
        return "Unknown Location (Simulated)"
    
    def _mock_owner_lookup(self, ip: str) -> str:
        """محاكاة البحث عن المالك"""
        return "Unknown Owner (Simulated)"
    
    def _find_related_incidents(self, incident: 'Incident') -> List[str]:
        """البحث عن حوادث ذات صلة"""
        # في النظام الحقيقي، يتم البحث في قاعدة البيانات
        return []


class Severity(Enum):
    """مستويات شدة الحوادث"""
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class IncidentStatus(Enum):
    """حالات الحادث الأمني"""
    NEW = "new"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class SecurityTool:
    """فئة أساسية لأدوات الأمن"""
    
    def __init__(self, name: str, tool_type: str):
        self.name = name
        self.tool_type = tool_type
        self.enabled = True
    
    def execute(self, action: str, params: Dict) -> Dict:
        """تنفيذ إجراء على الأداة"""
        raise NotImplementedError
    
    def get_status(self) -> Dict:
        """الحصول على حالة الأداة"""
        return {
            "name": self.name,
            "type": self.tool_type,
            "enabled": self.enabled,
            "status": "active" if self.enabled else "disabled"
        }


class FirewallTool(SecurityTool):
    """أداة جدار الحماية"""
    
    def __init__(self):
        super().__init__("Firewall", "firewall")
        self.blocked_ips = set()
    
    def execute(self, action: str, params: Dict) -> Dict:
        if action == "block_ip":
            ip = params.get("ip")
            if ip:
                self.blocked_ips.add(ip)
                logger.info(f"تم حظر عنوان IP: {ip}")
                return {"success": True, "action": "block_ip", "ip": ip}
        elif action == "unblock_ip":
            ip = params.get("ip")
            if ip and ip in self.blocked_ips:
                self.blocked_ips.remove(ip)
                logger.info(f"تم إزالة الحظر عن عنوان IP: {ip}")
                return {"success": True, "action": "unblock_ip", "ip": ip}
        elif action == "get_blocked_ips":
            return {"success": True, "blocked_ips": list(self.blocked_ips)}
        
        return {"success": False, "error": "إجراء غير معروف"}


class SIEMTool(SecurityTool):
    """أداة SIEM لجمع وتحليل السجلات"""
    
    def __init__(self):
        super().__init__("SIEM", "siem")
        self.events = []
    
    def execute(self, action: str, params: Dict) -> Dict:
        if action == "query_logs":
            query = params.get("query", "")
            time_range = params.get("time_range", "1h")
            logger.info(f"جارٍ البحث في السجلات: {query}")
            return {
                "success": True,
                "events": [e for e in self.events if query in str(e)],
                "count": len(self.events)
            }
        elif action == "add_event":
            event = params.get("event")
            if event:
                self.events.append(event)
                return {"success": True, "message": "تم إضافة الحدث"}
        elif action == "get_stats":
            return {
                "success": True,
                "total_events": len(self.events),
                "tool": self.name
            }
        
        return {"success": False, "error": "إجراء غير معروف"}


class EmailTool(SecurityTool):
    """أداة إرسال البريد الإلكتروني للإشعارات"""
    
    def __init__(self):
        super().__init__("EmailNotifier", "notification")
        self.sent_emails = []
    
    def execute(self, action: str, params: Dict) -> Dict:
        if action == "send_email":
            to = params.get("to")
            subject = params.get("subject")
            body = params.get("body")
            
            if to and subject:
                email_record = {
                    "to": to,
                    "subject": subject,
                    "body": body,
                    "timestamp": datetime.now().isoformat()
                }
                self.sent_emails.append(email_record)
                logger.info(f"تم إرسال بريد إلى: {to} - الموضوع: {subject}")
                return {"success": True, "email_id": len(self.sent_emails)}
        
        elif action == "get_sent_emails":
            return {"success": True, "emails": self.sent_emails}
        
        return {"success": False, "error": "إجراء غير معروف"}


class Incident:
    """تمثيل الحادث الأمني"""
    
    def __init__(self, title: str, severity: Severity, source: str, description: str = ""):
        self.id = self._generate_id(title, source)
        self.title = title
        self.severity = severity
        self.source = source
        self.description = description
        self.status = IncidentStatus.NEW
        self.created_at = datetime.now()
        self.updated_at = datetime.now()
        self.actions_taken = []
        self.assigned_to = None
        self.enrichment_data: Optional[EnrichmentData] = None
        self.time_to_detect: Optional[float] = None
        self.time_to_respond: Optional[float] = None
        self.responded_at: Optional[datetime] = None
        self.resolved_at: Optional[datetime] = None
        self.tags = []
        self.evidence = []
    
    def _generate_id(self, title: str, source: str) -> str:
        """إنشاء معرف فريد للحادث"""
        timestamp = datetime.now().isoformat()
        data = f"{title}{source}{timestamp}"
        return f"INC-{hashlib.md5(data.encode()).hexdigest()[:8].upper()}"
    
    def update_status(self, status: IncidentStatus):
        """تحديث حالة الحادث"""
        old_status = self.status
        self.status = status
        self.updated_at = datetime.now()
        
        # حساب وقت الاستجابة
        if status == IncidentStatus.INVESTIGATING and old_status == IncidentStatus.NEW:
            self.time_to_detect = (datetime.now() - self.created_at).total_seconds()
        
        # حساب وقت الحل
        if status in [IncidentStatus.RESOLVED, IncidentStatus.FALSE_POSITIVE]:
            self.resolved_at = datetime.now()
            if self.responded_at:
                self.time_to_respond = (self.resolved_at - self.responded_at).total_seconds()
        
        logger.info(f"تم تحديث حالة الحادث {self.id} إلى: {status.value}")
    
    def add_action(self, action: str, result: Dict):
        """إضافة إجراء تم اتخاذه"""
        if not self.responded_at:
            self.responded_at = datetime.now()
        
        self.actions_taken.append({
            "action": action,
            "result": result,
            "timestamp": datetime.now().isoformat()
        })
        self.updated_at = datetime.now()
    
    def add_evidence(self, evidence_type: str, evidence_data: str):
        """إضافة دليل للحادث"""
        self.evidence.append({
            "type": evidence_type,
            "data": evidence_data,
            "added_at": datetime.now().isoformat()
        })
        logger.info(f"تم إضافة دليل للحادث {self.id}: {evidence_type}")
    
    def add_tag(self, tag: str):
        """إضافة وسم للحادث"""
        if tag not in self.tags:
            self.tags.append(tag)
    
    def set_enrichment(self, enrichment: EnrichmentData):
        """تعيين بيانات الإثراء"""
        self.enrichment_data = enrichment
        logger.info(f"تم إثراء الحادث {self.id}")
    
    def get_metrics(self) -> Dict:
        """الحصول على مقاييس الحادث"""
        return {
            "id": self.id,
            "time_to_detect_seconds": self.time_to_detect,
            "time_to_respond_seconds": self.time_to_respond,
            "total_actions": len(self.actions_taken),
            "total_evidence": len(self.evidence),
            "enriched": self.enrichment_data is not None
        }
    
    def to_dict(self) -> Dict:
        """تحويل الحادث إلى قاموس"""
        result = {
            "id": self.id,
            "title": self.title,
            "severity": self.severity.name,
            "source": self.source,
            "description": self.description,
            "status": self.status.value,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "actions_taken": self.actions_taken,
            "assigned_to": self.assigned_to,
            "tags": self.tags,
            "evidence_count": len(self.evidence)
        }
        
        if self.enrichment_data:
            result["enrichment"] = self.enrichment_data.to_dict()
        
        if self.time_to_detect:
            result["time_to_detect_seconds"] = self.time_to_detect
        
        if self.time_to_respond:
            result["time_to_respond_seconds"] = self.time_to_respond
        
        return result


class Playbook:
    """كتاب التشغيل - سير العمل الآلي للاستجابة"""
    
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.steps = []
        self.triggers = []
        self.enabled = True
        self.approval_required = False
        self.max_execution_time = 300  # ثواني
        self.rollback_steps = []
        self.execution_history = []
    
    def add_step(self, step_name: str, tool: str, action: str, 
                 conditions: Dict = None, rollback_action: str = None):
        """إضافة خطوة إلى سير العمل"""
        step = {
            "name": step_name,
            "tool": tool,
            "action": action,
            "conditions": conditions or {},
            "order": len(self.steps) + 1,
            "rollback_action": rollback_action,
            "timeout": 60
        }
        self.steps.append(step)
        
        if rollback_action:
            self.rollback_steps.append({
                "step_name": step_name,
                "action": rollback_action,
                "tool": tool
            })
        
        logger.info(f"تم إضافة خطوة '{step_name}' إلى playbook '{self.name}'")
    
    def add_trigger(self, condition: Dict):
        """إضافة شرط تشغيل"""
        self.triggers.append(condition)
    
    def set_approval_required(self, required: bool, approvers: List[str] = None):
        """تعيين الحاجة للموافقة"""
        self.approval_required = required
        self.approvers = approvers or []
        logger.info(f"تم تعيين الحاجة للموافقة: {required}")
    
    def should_execute(self, incident: Incident) -> bool:
        """تحديد ما إذا كان يجب تنفيذ كتاب التشغيل"""
        if not self.enabled:
            return False
        
        for trigger in self.triggers:
            if self._check_condition(trigger, incident):
                return True
        return len(self.triggers) == 0
    
    def _check_condition(self, condition: Dict, incident: Incident) -> bool:
        """التحقق من شرط معين"""
        if "severity" in condition:
            if isinstance(condition["severity"], list):
                if incident.severity.name not in condition["severity"]:
                    return False
            elif incident.severity.name != condition["severity"]:
                return False
        if "source" in condition:
            if incident.source != condition["source"]:
                return False
        if "tags" in condition:
            if not any(tag in incident.tags for tag in condition["tags"]):
                return False
        return True
    
    def record_execution(self, incident_id: str, success: bool, duration: float):
        """تسجيل تنفيذ كتاب التشغيل"""
        self.execution_history.append({
            "incident_id": incident_id,
            "timestamp": datetime.now().isoformat(),
            "success": success,
            "duration_seconds": duration
        })
    
    def get_execution_stats(self) -> Dict:
        """الحصول على إحصائيات التنفيذ"""
        if not self.execution_history:
            return {"total_executions": 0}
        
        total = len(self.execution_history)
        successful = sum(1 for e in self.execution_history if e["success"])
        avg_duration = sum(e["duration_seconds"] for e in self.execution_history) / total
        
        return {
            "total_executions": total,
            "successful_executions": successful,
            "failed_executions": total - successful,
            "success_rate": (successful / total) * 100,
            "average_duration_seconds": avg_duration
        }
    
    def to_dict(self) -> Dict:
        return {
            "name": self.name,
            "description": self.description,
            "steps_count": len(self.steps),
            "triggers_count": len(self.triggers),
            "enabled": self.enabled,
            "approval_required": self.approval_required,
            "execution_stats": self.get_execution_stats()
        }


class SOAREngine:
    """محرك SOAR الرئيسي"""
    
    def __init__(self):
        self.tools: Dict[str, SecurityTool] = {}
        self.incidents: Dict[str, Incident] = {}
        self.playbooks: Dict[str, Playbook] = {}
        self.auto_response_enabled = True
        self.threat_intel = ThreatIntelligence()
        self.enricher = IncidentEnricher(self.threat_intel)
        self.task_queue = queue.Queue()
        self.metrics = {
            "total_incidents_created": 0,
            "total_playbooks_executed": 0,
            "total_iocs_checked": 0,
            "average_response_time": 0
        }
        
        logger.info("تم تهيئة محرك SOAR")
    
    def register_tool(self, tool: SecurityTool):
        """تسجيل أداة أمنية"""
        self.tools[tool.name] = tool
        logger.info(f"تم تسجيل الأداة: {tool.name}")
    
    def create_playbook(self, name: str, description: str) -> Playbook:
        """إنشاء كتاب تشغيل جديد"""
        playbook = Playbook(name, description)
        self.playbooks[name] = playbook
        logger.info(f"تم إنشاء كتاب التشغيل: {name}")
        return playbook
    
    def create_incident(self, title: str, severity: Severity, 
                       source: str, description: str = "",
                       auto_enrich: bool = True) -> Incident:
        """إنشاء حادث أمني جديد"""
        incident = Incident(title, severity, source, description)
        self.incidents[incident.id] = incident
        self.metrics["total_incidents_created"] += 1
        logger.info(f"تم إنشاء الحادث: {incident.id} - {title}")
        
        # إثراء الحادث تلقائيًا
        if auto_enrich:
            enrichment = self.enricher.enrich_incident(incident)
            incident.set_enrichment(enrichment)
            
            # إضافة وسوم بناءً على الإثراء
            if enrichment.threat_actor:
                incident.add_tag(enrichment.threat_actor)
            if enrichment.reputation_score < -50:
                incident.add_tag("high_risk")
        
        if self.auto_response_enabled:
            self.execute_playbooks(incident)
        
        return incident
    
    def execute_playbooks(self, incident: Incident):
        """تنفيذ كتب التشغيل المطابقة"""
        logger.info(f"جارٍ تقييم كتب التشغيل للحادث {incident.id}")
        start_time = time.time()
        
        for playbook in self.playbooks.values():
            if playbook.should_execute(incident):
                logger.info(f"تنفيذ كتاب التشغيل: {playbook.name}")
                success = self.execute_playbook(playbook, incident)
                duration = time.time() - start_time
                playbook.record_execution(incident.id, success, duration)
                self.metrics["total_playbooks_executed"] += 1
    
    def execute_playbook(self, playbook: Playbook, incident: Incident) -> bool:
        """تنفيذ خطوات كتاب التشغيل"""
        success = True
        start_time = time.time()
        
        try:
            for step in sorted(playbook.steps, key=lambda x: x["order"]):
                tool_name = step["tool"]
                action = step["action"]
                
                if tool_name in self.tools:
                    tool = self.tools[tool_name]
                    
                    # تحضير المعاملات بناءً على الحادث
                    params = self._prepare_params(step, incident)
                    
                    # تنفيذ الإجراء
                    result = tool.execute(action, params)
                    
                    if not result.get("success", False):
                        success = False
                    
                    # تسجيل الإجراء في الحادث
                    incident.add_action(f"{playbook.name}:{step['name']}", result)
                    
                    logger.info(f"تم تنفيذ الخطوة '{step['name']}': {result}")
                else:
                    logger.error(f"الأداة '{tool_name}' غير موجودة")
                    success = False
        except Exception as e:
            logger.error(f"خطأ في تنفيذ playbook: {e}")
            success = False
        
        return success
    
    def _prepare_params(self, step: Dict, incident: Incident) -> Dict:
        """تحضير معلمات التنفيذ بناءً على الحادث"""
        params = {}
        
        if "ip" in step.get("conditions", {}):
            params["ip"] = step["conditions"]["ip"]
        
        # استخراج IP من وصف الحادث
        if incident.source == "firewall":
            ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
            matches = re.findall(ip_pattern, incident.description)
            if matches:
                params["ip"] = matches[0]
        
        # إضافة معلومات البريد الإلكتروني
        if step["action"] == "send_email":
            if "to" in step.get("conditions", {}):
                params["to"] = step["conditions"]["to"]
            if "subject" in step.get("conditions", {}):
                params["subject"] = f"[{incident.severity.name}] {step['conditions']['subject']}"
            params["body"] = f"""
حادث أمني جديد:
المعرف: {incident.id}
العنوان: {incident.title}
الشدة: {incident.severity.name}
المصدر: {incident.source}
الوصف: {incident.description}

تم الإنشاء: {incident.created_at.isoformat()}
            """.strip()
        
        return params
    
    def check_threat_intel(self, indicator: str, indicator_type: str) -> Dict:
        """التحقق من مؤشر تهديد"""
        self.metrics["total_iocs_checked"] += 1
        return self.threat_intel.check_ioc(indicator, indicator_type)
    
    def add_threat_indicator(self, indicator: str, indicator_type: str, 
                            threat_info: Dict = None):
        """إضافة مؤشر تهديد جديد"""
        self.threat_intel.add_ioc(indicator, indicator_type, threat_info)
    
    def get_incident(self, incident_id: str) -> Optional[Incident]:
        """الحصول على تفاصيل الحادث"""
        return self.incidents.get(incident_id)
    
    def list_incidents(self, status: IncidentStatus = None) -> List[Dict]:
        """سرد الحوادث"""
        incidents = []
        for inc in self.incidents.values():
            if status is None or inc.status == status:
                incidents.append(inc.to_dict())
        return incidents
    
    def get_dashboard_stats(self) -> Dict:
        """الحصول على إحصائيات لوحة التحكم"""
        total = len(self.incidents)
        by_status = {}
        by_severity = {}
        
        # حساب مقاييس الاستجابة
        response_times = []
        enriched_count = 0
        
        for incident in self.incidents.values():
            # حسب الحالة
            status = incident.status.value
            by_status[status] = by_status.get(status, 0) + 1
            
            # حسب الشدة
            severity = incident.severity.name
            by_severity[severity] = by_severity.get(severity, 0) + 1
            
            # جمع أوقات الاستجابة
            if incident.time_to_respond:
                response_times.append(incident.time_to_respond)
            
            if incident.enrichment_data:
                enriched_count += 1
        
        avg_response_time = sum(response_times) / len(response_times) if response_times else 0
        
        return {
            "total_incidents": total,
            "by_status": by_status,
            "by_severity": by_severity,
            "tools_registered": len(self.tools),
            "playbooks_active": sum(1 for p in self.playbooks.values() if p.enabled),
            "enriched_incidents": enriched_count,
            "average_response_time_seconds": avg_response_time,
            "system_metrics": self.metrics,
            "threat_intel_stats": self.threat_intel.get_statistics()
        }


def main():
    """الدالة الرئيسية للتشغيل"""
    print("=" * 60)
    print("نظام SOAR - أتمتة الاستجابة للحوادث الأمنية")
    print("=" * 60)
    
    # تهيئة المحرك
    soar = SOAREngine()
    
    # تسجيل الأدوات
    firewall = FirewallTool()
    siem = SIEMTool()
    email = EmailTool()
    
    soar.register_tool(firewall)
    soar.register_tool(siem)
    soar.register_tool(email)
    
    # إنشاء كتاب تشغيل للاستجابة التلقائية
    phishing_playbook = soar.create_playbook(
        "Phishing Response",
        "سير الاستجابة التلقائية لهجمات التصيد"
    )
    
    phishing_playbook.add_trigger({"severity": "HIGH"})
    phishing_playbook.add_step(
        "Block Malicious IP",
        "Firewall",
        "block_ip",
        {"ip": "auto-detect"}
    )
    phishing_playbook.add_step(
        "Send Alert Email",
        "EmailNotifier",
        "send_email",
        {"to": "soc@company.com", "subject": "Alert: Phishing Attack Detected"}
    )
    phishing_playbook.add_step(
        "Log to SIEM",
        "SIEM",
        "add_event",
        {}
    )
    
    # إنشاء كتاب تشغيل آخر
    critical_playbook = soar.create_playbook(
        "Critical Incident Response",
        "الاستجابة للحوادث الحرجة"
    )
    
    critical_playbook.add_trigger({"severity": "CRITICAL"})
    critical_playbook.add_step(
        "Immediate Block",
        "Firewall",
        "block_ip",
        {"ip": "auto-detect"}
    )
    critical_playbook.add_step(
        "Critical Alert",
        "EmailNotifier",
        "send_email",
        {"to": "ciso@company.com", "subject": "CRITICAL SECURITY INCIDENT"}
    )
    
    print("\n✓ تم تهيئة النظام بنجاح")
    print(f"✓ عدد الأدوات المسجلة: {len(soar.tools)}")
    print(f"✓ عدد كتب التشغيل: {len(soar.playbooks)}")
    
    # محاكاة حوادث
    print("\n" + "=" * 60)
    print("محاكاة حوادث أمنية")
    print("=" * 60)
    
    # حادث 1: تصيد عالي الشدة
    incident1 = soar.create_incident(
        title="Phishing Attack Detected",
        severity=Severity.HIGH,
        source="firewall",
        description="Suspicious connection from IP 192.168.1.100 attempting phishing"
    )
    
    # حادث 2: حرج
    incident2 = soar.create_incident(
        title="Ransomware Activity",
        severity=Severity.CRITICAL,
        source="endpoint",
        description="Ransomware behavior detected from IP 10.0.0.50"
    )
    
    # حادث 3: منخفض الشدة (لن يشغل كتب التشغيل)
    incident3 = soar.create_incident(
        title="Failed Login Attempt",
        severity=Severity.LOW,
        source="authentication",
        description="Multiple failed login attempts for user admin"
    )
    
    # عرض النتائج
    print("\n" + "=" * 60)
    print("تقرير الحوادث")
    print("=" * 60)
    
    for inc_id, incident in soar.incidents.items():
        print(f"\n📋 الحادث: {incident.id}")
        print(f"   العنوان: {incident.title}")
        print(f"   الشدة: {incident.severity.name}")
        print(f"   الحالة: {incident.status.value}")
        print(f"   المصدر: {incident.source}")
        print(f"   الإجراءات المتخذة: {len(incident.actions_taken)}")
        
        if incident.actions_taken:
            print("   التفاصيل:")
            for action in incident.actions_taken:
                print(f"      - {action['action']}: {action['result']}")
    
    # إحصائيات لوحة التحكم
    print("\n" + "=" * 60)
    print("إحصائيات لوحة التحكم")
    print("=" * 60)
    
    stats = soar.get_dashboard_stats()
    print(f"إجمالي الحوادث: {stats['total_incidents']}")
    print(f"حسب الحالة: {stats['by_status']}")
    print(f"حسب الشدة: {stats['by_severity']}")
    print(f"الأدوات النشطة: {stats['tools_registered']}")
    print(f"كتب التشغيل المفعلة: {stats['playbooks_active']}")
    
    # حفظ التقرير
    report = {
        "timestamp": datetime.now().isoformat(),
        "statistics": stats,
        "incidents": [inc.to_dict() for inc in soar.incidents.values()]
    }
    
    with open("soar_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    
    print(f"\n✓ تم حفظ التقرير في ملف: soar_report.json")
    print("=" * 60)
    print("انتهى التشغيل بنجاح!")
    print("=" * 60)


if __name__ == "__main__":
    main()
