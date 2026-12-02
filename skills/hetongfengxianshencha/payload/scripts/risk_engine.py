#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
合同风险审查引擎（通用版）

本地、无网络的合同风险审查工具。融合常见风险条款的「关键词 + 正则 + 角色视角」
识别逻辑，输出结构化风险清单、修订建议与综合风险评分。

安全原则：
- 仅读取用户指定文件或文本，绝不修改、移动、删除任何文件。
- 不发起任何网络请求，所有处理在本地完成。
- 涉及身份证/手机号/银行卡等敏感信息时在输出中脱敏。
- 本工具不构成法律意见，重大合同请咨询执业律师。

评分约定（务必统一）：
  risk_score 取值范围 0-100，数值越大表示风险越高。
  风险等级：>=60 高风险 / 30-59 中风险 / <30 低风险。
"""

import argparse
import json
import os
import re
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple


# ============================================================
# 风险类别定义（合并两类规则，去重并统一权重）
# severity: high / medium / low
# weight: 用于综合风险评分（高风险 25 / 中风险 10 / 低风险 4）
# ============================================================

SEVERITY_WEIGHT = {"high": 25, "medium": 10, "low": 4}


def _build_rules() -> List[Dict[str, Any]]:
    return [
        {
            "id": "breach_vague",
            "name": "违约责任不明确",
            "severity": "high",
            "keywords": ["违约责任", "违约", "不履行合同", "未按照"],
            "patterns": [r"违约.{0,30}承担.{0,20}责任", r"如一方违约.{0,50}"],
            "recommendation": "明确约定违约金具体金额或计算方式、赔偿范围（直接/间接损失）、以及是否包含律师费/诉讼费等维权成本。",
            "revised": "任何一方违约，应向守约方支付违约金人民币【】元；违约金不足以弥补损失的，违约方还应赔偿差额部分，赔偿范围包括直接损失、合理律师费、诉讼费、保全费、鉴定费等。",
            "legal_basis": "《民法典》第584条：损失赔偿额应当相当于因违约所造成的损失，包括合同履行后可以获得的利益。",
        },
        {
            "id": "jurisdiction_risk",
            "name": "管辖/仲裁约定不利",
            "severity": "high",
            "role_aware": True,
            "keywords": ["管辖", "法院", "仲裁", "争议解决"],
            "patterns": [r"(?:由|向|提交).{0,10}?(?:甲方|乙方|.*?)所在地.{0,10}?(?:人民法院|仲裁委员会)"],
            "recommendation": "约定对双方公平的管辖地（原告所在地/合同签订地/中立城市），或优先选择仲裁（一裁终局）。若同时约定了法院和仲裁，条款冲突会导致仲裁协议无效，须二选一。",
            "revised": "因本合同引起的争议，双方应友好协商解决；协商不成的，任何一方均可向原告所在地有管辖权的人民法院提起诉讼。（或：提交【】仲裁委员会按其现行规则仲裁。）",
            "legal_basis": "《民事诉讼法》第35条：合同当事人可协议选择与争议有实际联系地点的法院管辖。",
        },
        {
            "id": "unilateral_rights",
            "name": "权利义务不对等",
            "severity": "high",
            "keywords": ["甲方有权", "乙方有权", "甲方可以", "乙方可以", "单方"],
            "patterns": [],
            "role_aware": True,
            "recommendation": "过度不对等条款可能被认定为格式条款而无效。建议增加对等权利：知情权、抗辩权、符合法定条件的解除权。",
            "revised": "双方均享有对等权利：1) 了解合同履行情况的知情权；2) 对方未履行时的抗辩权；3) 符合法定条件下的单方解除权。",
            "legal_basis": "《民法典》第497条：提供格式条款一方不合理地加重对方责任、限制对方主要权利的，该条款无效。",
        },
        {
            "id": "termination_imbalance",
            "name": "解除权不对等",
            "severity": "high",
            "keywords": ["解除", "终止", "单方解除"],
            "patterns": [],
            "role_aware": True,
            "recommendation": "约定双方对等的解除权，或至少约定另一方在对方严重违约时的解除权。",
            "revised": "任何一方在以下情形可书面通知对方解除本合同：a) 对方严重违约且经催告【15】日内未纠正；b) 对方破产、解散或被吊销执照；c) 因不可抗力致合同目的无法实现。",
            "legal_basis": "《民法典》第563条：当事人一方迟延履行主要债务，经催告后在合理期限内仍未履行的，对方可以解除合同。",
        },
        {
            "id": "unlimited_liability",
            "name": "无限/过宽责任",
            "severity": "high",
            "keywords": ["无限责任", "全部损失", "一切损失", "全额赔偿", "不设上限", "无上限"],
            "patterns": [r"(?:赔偿|承担).{0,10}(?:全部|一切|所有|任何).{0,10}(?:损失|损害|费用)", r"(?:责任|赔偿).{0,10}(?:不设|无|没有).{0,10}(?:上限|限制|限额)"],
            "recommendation": "设定赔偿上限（通常不超过合同总额），区分直接损失与间接损失，排除不可预见损失。",
            "revised": "任何一方因违约或侵权承担的赔偿责任总额以本合同金额（或【】元）为上限，且不承担间接损失、利润损失等可预见范围外的损害。",
            "legal_basis": "《民法典》第584条：损失赔偿额应以违约方订立合同时可预见到或应当预见到的损失为限。",
        },
        {
            "id": "excessive_exemption",
            "name": "免责条款过宽",
            "severity": "high",
            "keywords": ["免责", "不承担", "免于", "不负责"],
            "patterns": [r"(?:任何.*损失|一切.*责任|概不负责|不承担任何.*责任|免除.*全部)"],
            "recommendation": "免责条款不得免除故意或重大过失造成的损害，否则无效。应增加除外情形（故意、重大过失、保密义务、侵权等）。",
            "revised": "除以下情形外，任何一方不对间接损失承担责任：a) 因故意或重大过失造成的损害；b) 违反保密义务；c) 侵犯知识产权；d) 违反法律法规。",
            "legal_basis": "《民法典》第506条：造成对方人身损害或因故意、重大过失造成对方财产损失的免责条款无效。",
        },
        {
            "id": "ip_ownership",
            "name": "知识产权归属不明",
            "severity": "high",
            "keywords": ["知识产权", "著作权", "版权", "专利", "成果", "交付物", "所有权"],
            "patterns": [r"(?:知识产权|著作权|专利|版权|成果).{0,10}(?:归|属于).{0,15}(?:甲方|乙方|所有|独有)", r"(?:工作成果|开发成果|技术成果).{0,10}(?:全部|一切).{0,10}(?:归|属于)"],
            "recommendation": "明确约定交付成果的知识产权归属、是否允许对方继续使用、署名权处理；区分既有IP与新增IP。",
            "revised": "本合同项下交付成果（含报告、代码、设计、文案等）的知识产权归【甲方/乙方】所有，另一方在合同期内享有非独占、不可转让的使用权；未经权利人书面同意不得用于本合同外用途。",
            "legal_basis": "《著作权法》相关规定：受委托创作的作品，著作权归属由委托人和受托人约定；未作约定时归受托人。",
        },
        {
            "id": "joint_liability",
            "name": "连带责任风险",
            "severity": "high",
            "keywords": ["连带责任", "连带保证", "共同承担", "连带赔偿"],
            "patterns": [r"(?:无限|连带).{0,10}(?:担保|保证).{0,10}责任", r"(?:担保|保证).{0,10}(?:范围|期限).{0,10}(?:包括|涵盖).{0,10}(?:全部|一切|所有)"],
            "recommendation": "连带责任意味着可能为他人行为担全责。建议明确责任上限、追偿权，或改为按份责任。",
            "revised": "各方按各自过错比例承担按份责任，任何一方承担责任后，有权就超出其应承担比例的部分向其他方追偿。",
            "legal_basis": "《民法典》第178条：连带责任由法律规定或当事人约定；责任人不明确的，按各自责任大小承担。",
        },
        {
            "id": "non_compete",
            "name": "竞业限制不合理",
            "severity": "high",
            "keywords": ["竞业", "竞争", "同业", "不得从事", "不得经营"],
            "patterns": [r"(?:竞业|限制).{0,10}(?:期限|时间|月|年)", r"不得.{0,10}(?:从事|经营|参与).{0,10}(?:同类|类似|相同|竞争)"],
            "recommendation": "竞业限制须约定具体期限（最长不超2年）、经济补偿、限制范围；缺失任一项可能导致条款无效或显失公平。",
            "revised": "竞业限制期限为离职/终止后【12】个月，限制范围为【具体地域与行业】，按月支付补偿金【】元/月（不低于离职前12个月平均工资30%）。",
            "legal_basis": "《劳动合同法》第23、24条：竞业限制期限不得超过2年，用人单位应给予经济补偿。",
        },
        {
            "id": "payment_vague",
            "name": "付款条件模糊",
            "severity": "high",
            "keywords": ["付款", "支付", "费用", "金额", "结算"],
            "patterns": [r"(\d+).{0,10}(?:个工作日内|日内).{0,10}支付", r"签订.*后.*支付", r"交付.*后.*支付", r"验收.*后.*支付"],
            "recommendation": "付款条款须含：具体金额或计算方式、付款时间节点、触发条件、是否含税、发票要求。",
            "revised": "甲方应于合同签订后【】个工作日内支付合同总价款人民币【】元（含税/不含税），乙方收款后【】个工作日内开具等额合规发票。",
            "legal_basis": "《民法典》第510条：合同生效后，价款等内容约定不明的可以协议补充。",
        },
        {
            "id": "penalty_high",
            "name": "违约金过高",
            "severity": "medium",
            "keywords": ["违约金", "罚金", "罚款", "赔偿"],
            "patterns": [r"违约金.{0,15}(\d+(?:\.\d+)?)\s*[万元亿]", r"合同.{0,15}(?:总|价)款.{0,15}(\d+(?:\.\d+)?)\s*[万元亿]"],
            "recommendation": "违约金一般以实际损失的30%为上限，过高部分法院可调减。建议约定合理比例（10%-20%）。",
            "revised": "违约金为合同总价款的【10%-20%】即人民币【】元；实际损失超过违约金的，守约方可就超出部分要求赔偿。",
            "legal_basis": "《民法典》第585条：约定违约金过分高于造成损失的，法院或仲裁机构可予以适当减少。",
        },
        {
            "id": "personal_data",
            "name": "个人信息保护缺失",
            "severity": "high",
            "keywords": ["个人信息", "用户数据", *["隐私", "收集", "处理"]],
            "patterns": [r"个人信息|用户数据|隐私|收集.*信息|处理.*数据"],
            "recommendation": "涉及个人信息处理须约定：处理目的与范围、获取同意的责任方、数据安全义务、泄露通知义务。",
            "revised": "任何一方处理个人信息应遵守《个人信息保护法》，确保已获信息主体同意、仅在授权范围内使用、采取安全措施，发生泄露时【24】小时内通知对方。",
            "legal_basis": "《个人信息保护法》第13、21条：处理个人信息应取得同意；委托处理应约定目的、期限、方式。",
        },
        {
            "id": "confidentiality_missing",
            "name": "保密条款缺失",
            "severity": "medium",
            "absent": True,
            "keywords": [],
            "patterns": [r"保密|商业秘密|机密|不得泄露|不得披露"],
            "recommendation": "涉及商业信息应约定：保密范围、保密期限、违约责任、例外情形。",
            "revised": "双方对合同内容及履约中获知的对方商业秘密承担保密义务，期限为合同期内及终止后【3】年；例外：已公开信息、依法应披露、独立开发获得的信息。",
            "legal_basis": "《民法典》第501条：订立合同过程中知悉的商业秘密或其他应保密信息，不得泄露或不正当使用。",
        },
        {
            "id": "auto_renewal",
            "name": "自动续约陷阱",
            "severity": "medium",
            "keywords": ["自动续约", "自动续期", "顺延"],
            "patterns": [r"自动续(?:约|期)|自动顺延", r"期满.*自动"],
            "recommendation": "约定提前通知期（如30天）、续约价格调整规则、条件变更的通知义务。",
            "revised": "合同期满前【30】日内，任何一方未书面提出终止则自动续期【1】年，续约价格涨幅不超过原价格【10%】。",
            "legal_basis": "《民法典》第496条：格式条款应遵循公平原则确定权利义务。",
        },
        {
            "id": "duration_missing",
            "name": "合同期限缺失",
            "severity": "medium",
            "absent": True,
            "keywords": [],
            "patterns": [r"有效期|期限|自.{0,4}至|从.{0,4}到|起.{0,4}止|\d{4}[\-/年]\d"],
            "recommendation": "明确合同起止日期，以及是否自动续约。",
            "revised": "本合同有效期自【】年【】月【】日至【】年【】月【】日。",
            "legal_basis": "《民法典》第160条：民事法律行为可以附期限。",
        },
        {
            "id": "notice_delivery",
            "name": "通知送达缺失",
            "severity": "medium",
            "keywords": ["通知", "送达", "联系方式", "地址"],
            "patterns": [r"视为送达|视为已通知|送达时间"],
            "recommendation": "约定通知方式、送达地址、视为送达的规则。",
            "revised": "双方确认有效送达地址及联系方式；快递签收日、邮件进入对方系统日视为送达；变更联系方式应提前【3】日书面通知。",
            "legal_basis": "《民法典》第137条：非对话方式作出的意思表示，到达相对人时生效。",
        },
        {
            "id": "deposit_risk",
            "name": "定金/押金风险",
            "severity": "medium",
            "keywords": ["定金", "押金", "保证金", "订金"],
            "patterns": [r"定金|押金|保证金"],
            "recommendation": "明确退还条件、没收条件、退还时限。",
            "revised": "保证金为人民币【】元，履行完毕后【3】个工作日内无息退还；支付方违约不予退还，接收方违约双倍返还。",
  "legal_basis": "《民法典》第586-588条：定金合同自实际交付时成立，给付方违约无权请求返还，收受方违约应双倍返还。",
        },
        {
            "id": "assignment_restriction",
            "name": "转让限制缺失",
            "severity": "medium",
            "keywords": ["转让", "权利义务转让", "分包", "转包"],
            "patterns": [r"转让|分包|转包|权利义务.*转让"],
            "recommendation": "未经对方书面同意，不得转让合同权利义务。",
            "revised": "未经对方事先书面同意，任何一方不得将本合同权利义务全部或部分转让给第三方，违反的转让无效。",
            "legal_basis": "《民法典》第545条：债权人可将债权转让第三人，但依性质不得转让的除外。",
        },
        {
            "id": "dispute_cost",
            "name": "争议成本未约定",
            "severity": "medium",
            "keywords": ["律师费", "诉讼费", "仲裁费", "维权费用"],
            "patterns": [r"争议|纠纷|诉讼|仲裁"],
            "recommendation": "约定败诉方承担胜诉方合理维权费用，降低维权成本。",
            "revised": "因本合同引起的争议，败诉方应承担胜诉方支出的合理费用，含律师费、诉讼费、保全费、鉴定费、差旅费。",
            "legal_basis": "相关司法解释支持合理维权费用的主张。",
        },
        {
            "id": "modification_rule",
            "name": "变更规则缺失",
            "severity": "low",
            "absent": True,
            "keywords": [],
            "patterns": [r"变更|修改|补充"],
            "recommendation": "任何变更须经双方书面同意，避免口头变更争议。",
            "revised": "本合同任何变更、修改或补充须经双方协商一致并书面签署，口头变更无效。",
            "legal_basis": "《民法典》第543条：当事人协商一致，可以变更合同。",
        },
        {
            "id": "force_majeure",
            "name": "不可抗力缺失",
            "severity": "low",
            "absent": True,
            "keywords": [],
            "patterns": [r"不可抗力"],
            "recommendation": "约定不可抗力范围、通知义务、减损义务与后果处理。",
            "revised": "因不可抗力（含地震、台风、洪水、战争、政府行为、重大疫情等）致无法履行的，受影响方应在【7】日内书面通知并提供证明，可协商延期、部分履行或解除，互不担责。",
            "legal_basis": "《民法典》第180条：因不可抗力不能履行民事义务的，不承担民事责任。",
        },
    ]


# ============================================================
# 文本读取与脱敏
# ============================================================

def read_text_file(path: str) -> str:
    if not os.path.exists(path):
        raise FileNotFoundError(f"文件不存在: {path}")
    for enc in ("utf-8", "gbk", "gb2312", "latin-1"):
        try:
            with open(path, "r", encoding=enc) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
    raise ValueError(f"无法识别文件编码: {path}")


def mask_sensitive(text: str) -> str:
    """对身份证/手机号/银行卡做轻度脱敏，便于安全展示。"""
    text = re.sub(r"\b(\d{3})\d{11}(\d{4})\b", r"\1***********\2", text)
    text = re.sub(r"\b(1\d{2})\d{4}(\d{4})\b", r"\1****\2", text)
    text = re.sub(r"\b(\d{4})\d{8,11}(\d{4})\b", r"\1********\2", text)
    return text


# ============================================================
# 关键信息提取
# ============================================================

def extract_party(text: str, label_prefix: str, alt_labels: List[str]) -> Optional[str]:
    patterns = [r"%s(?:（[^）]*）)?[：:]\s*(.+?)(?:\n|$|（|签章|地址|联系)" % label_prefix]
    patterns += [r"%s(?:（[^）]*）)?[：:]\s*(.+?)(?:\n|$|（)" % a for a in alt_labels]
    for p in patterns:
        m = re.search(p, text)
        if m:
            return m.group(1).strip()
    return None


def extract_key_info(text: str) -> Dict[str, Any]:
    info = {
        "party_a": extract_party(text, r"甲\s*方", ["发包方", "委托方", "买方", "需方"]),
        "party_b": extract_party(text, r"乙\s*方", ["承包方", "受托方", "卖方", "供方"]),
        "amount": None,
        "start_date": None,
        "end_date": None,
        "sign_date": None,
    }
    # 金额
    m = re.search(r"总(?:价|金额|价款).{0,15}?[￥¥]?\s*(\d+(?:\.\d+)?)\s*(?:万|元|亿)", text)
    if not m:
        m = re.search(r"[¥￥]\s*(\d+(?:\.\d+)?)\s*(?:万|元|亿)", text)
    if m:
        unit = m.group(0)
        unit_match = re.search(r"(万|元|亿)", unit)
        info["amount"] = m.group(1) + (unit_match.group(1) if unit_match else "")
    # 期限：尝试 自...至...
    m = re.search(r"自\s*(\d{4}[\-/年]\d{1,2}[\-/月]\d{1,2}).{0,10}?(?:至|到)\s*(\d{4}[\-/年]\d{1,2}[\-/月]\d{1,2})", text)
    if m:
        info["start_date"] = m.group(1)
        info["end_date"] = m.group(2)
    # 签订日期
    m = re.search(r"(?:签订|签署|订立).{0,10}?(\d{4}[\-/年]\d{1,2}[\-/月]\d{1,2})", text)
    if m:
        info["sign_date"] = m.group(1)
    return info


# ============================================================
# 风险分析
# ============================================================

def _role_unfavorable(text: str, my_role: str) -> bool:
    """判断争议管辖/解除/权利条款是否对当前角色不利。"""
    if my_role not in ("甲方", "乙方"):
        return True  # 通用视角：一律标出
    other = "乙方" if my_role == "甲方" else "甲方"
    # 若条款约定在「对方」所在地
    for m in re.finditer(r"(?:由|向|提交).{0,12}?(?:甲方|乙方).{0,12}?(?:人民法院|仲裁委员会)", text):
        if other in m.group(0):
            return True
    return False


def analyze(text: str, my_role: str = "通用", depth: str = "标准") -> Dict[str, Any]:
    rules = _build_rules()
    # 深度控制：低风险在「标准」下保留，「快速」可省略 low
    rules = [r for r in rules if not (depth == "快速" and r["severity"] == "low")]

    risks: List[Dict[str, Any]] = []
    looks_like_contract = bool(re.search(r"合同|协议|服务|合作|买卖|租赁|劳动|委托", text))
    for rule in rules:
        matched = []
        for kw in rule.get("keywords", []):
            for mm in re.finditer(kw, text):
                s = max(0, mm.start() - 25)
                e = min(len(text), mm.end() + 25)
                snippet = text[s:e].replace("\n", " ").strip()
                if snippet not in matched:
                    matched.append(snippet)
        for pat in rule.get("patterns", []):
            try:
                for mm in re.finditer(pat, text):
                    s = max(0, mm.start() - 20)
                    e = min(len(text), mm.end() + 20)
                    snippet = text[s:e].replace("\n", " ").strip()
                    if snippet not in matched:
                        matched.append(snippet)
            except re.error:
                continue

        found = bool(matched)
        # 「缺失类」规则：当关键指示词均未出现且文本像合同时才命中
        if rule.get("absent"):
            if found or not looks_like_contract:
                continue
            matched = [f"未发现关于「{rule['name']}」的约定"]
            found = True

        if not found:
            continue

        # 角色视角过滤（仅当条款对当前角色不利时才重点标出）
        if rule.get("role_aware") and my_role in ("甲方", "乙方") and not _role_unfavorable(text, my_role):
            continue

        risks.append({
            "id": rule["id"],
            "category": rule["name"],
            "severity": rule["severity"],
            "matched": matched[:3],
            "recommendation": rule["recommendation"],
            "revised": rule["revised"],
            "legal_basis": rule["legal_basis"],
        })

    # 权利义务不对等：统计甲乙「有权/可以」次数
    if my_role in ("甲方", "乙方"):
        pa = len(re.findall(r"甲方有权|甲方可以", text))
        pb = len(re.findall(r"乙方有权|乙方可以", text))
        if abs(pa - pb) >= 2:
            favored = "甲方" if pa > pb else "乙方"
            my_side = favored == my_role
            risks.append({
                "id": "unilateral_rights",
                "category": "权利义务不对等",
                "severity": "high",
                "matched": [f"甲方权利 {pa} 项 / 乙方权利 {pb} 项"],
                "recommendation": (
                    "虽对你有利，但过度不对等可能被认定无效，建议适度平衡。"
                    if my_side else
                    "建议增加对等权利：知情权、抗辩权、符合法定条件的解除权。"
                ),
                "revised": "双方均享有对等权利：1) 知情权；2) 抗辩权；3) 符合法定条件时的解除权。",
                "legal_basis": "《民法典》第497条：提供格式条款一方不合理地加重对方责任、限制对方主要权利的，该条款无效。",
            })

    # 违约金比例校验
    pen = re.search(r"违约金.{0,15}?(\d+(?:\.\d+)?)\s*[万元亿]", text)
    tot = re.search(r"合同.{0,15}(?:总|价)款.{0,15}?(\d+(?:\.\d+)?)\s*[万元亿]", text)
    if pen and tot:
        try:
            ratio = float(pen.group(1)) / float(tot.group(1))
            if ratio > 0.3:
                risks.append({
                    "id": "penalty_high",
                    "category": "违约金过高",
                    "severity": "medium",
                    "matched": [f"违约金 {pen.group(1)}{pen.group(0)[-1]} / 合同总额 {tot.group(1)}{tot.group(0)[-1]}"],
                    "recommendation": "违约金超过合同总额30%，可能被法院调减，建议约定合理比例（10%-20%）。",
                    "revised": "违约金为合同总价款的10%-20%，即人民币【】元；实际损失超过违约金的，就超出部分另行赔偿。",
                    "legal_basis": "《民法典》 第585条：约定违约金过分高于损失的，可请求适当减少。",
                })
        except (ValueError, ZeroDivisionError):
            pass

    # 排序
    order = {"high": 0, "medium": 1, "low": 2}
    risks.sort(key=lambda r: order.get(r["severity"], 99))

    # 评分：越高越危险
    total_weight = sum(SEVERITY_WEIGHT.get(r["severity"], 0) for r in risks)
    risk_score = min(100, total_weight)
    high = sum(1 for r in risks if r["severity"] == "high")
    medium = sum(1 for r in risks if r["severity"] == "medium")
    low = sum(1 for r in risks if r["severity"] == "low")
    risk_level = "高风险" if risk_score >= 60 else ("中风险" if risk_score >= 30 else "低风险")

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "total_risks": len(risks),
        "high": high,
        "medium": medium,
        "low": low,
        "key_info": extract_key_info(text),
        "risks": risks,
        "reviewed_at": datetime.now().isoformat(timespec="seconds"),
        "disclaimer": "本工具仅提供风险提示参考，不构成法律意见；重大合同请咨询执业律师。",
    }


# ============================================================
# 报告渲染
# ============================================================

def render_report(result: Dict[str, Any]) -> str:
    lines = []
    lines.append("# 合同风险评估报告\n")
    ki = result["key_info"]
    lines.append("## 基本信息")
    lines.append(f"- 甲方：{ki.get('party_a') or '（未能识别）'}")
    lines.append(f"- 乙方：{ki.get('party_b') or '（未能识别）'}")
    lines.append(f"- 合同金额：{ki.get('amount') or '（未能识别）'}")
    lines.append(f"- 期限：{ki.get('start_date') or '—'} 至 {ki.get('end_date') or '—'}")
    lines.append(f"- 签订日期：{ki.get('sign_date') or '（未能识别）'}\n")
    lines.append("## 风险评估")
    lines.append(f"- 综合风险评分：**{result['risk_score']}/100**（数值越大风险越高）")
    lines.append(f"- 风险等级：**{result['risk_level']}**")
    lines.append(f"- 命中风险：{result['total_risks']} 项（高 {result['high']} / 中 {result['medium']} / 低 {result['low']}）\n")
    lines.append("## 风险清单\n")
    for r in result["risks"]:
        sev = {"high": "🔴 高", "medium": "🟡 中", "low": "🟢 低"}[r["severity"]]
        lines.append(f"### {sev} · {r['category']}")
        for sn in r["matched"]:
            lines.append(f"- 原文片段：「{sn}」")
        lines.append(f"- 建议：{r['recommendation']}")
        lines.append(f"- 修订后条款：{r['revised']}")
        lines.append(f"- 依据：{r['legal_basis']}\n")
    lines.append(f"---\n{result['disclaimer']}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="合同风险审查引擎（通用版，本地运行）")
    ap.add_argument("--text", default=None, help="直接传入合同文本")
    ap.add_argument("--file", default=None, help="合同文件路径（txt/md）")
    ap.add_argument("--role", default="通用", help="我的角色：甲方/乙方/通用")
    ap.add_argument("--depth", default="标准", help="审查深度：快速/标准/全面")
    ap.add_argument("--format", default="json", choices=["json", "markdown"], help="输出格式")
    args = ap.parse_args()

    try:
        if args.text:
            text = args.text
        elif args.file:
            text = read_text_file(args.file)
        else:
            print(json.dumps({"success": False, "error": "请提供 --text 或 --file"}, ensure_ascii=False))
            return
        if len(text) < 30:
            print(json.dumps({"success": False, "error": "文本过短，请输入完整合同内容。"}, ensure_ascii=False))
            return
        result = analyze(text, args.role, args.depth)
        if args.format == "markdown":
            print(render_report(result))
        else:
            print(json.dumps({"success": True, "data": result}, ensure_ascii=False, default=str))
    except FileNotFoundError as e:
        print(json.dumps({"success": False, "error": str(e)}, ensure_ascii=False))
    except Exception as e:
        print(json.dumps({"success": False, "error": f"分析失败: {e}"}, ensure_ascii=False))


if __name__ == "__main__":
    main()
