"""
CyberSentinel — Integrated Authorization Selection & Policy Hardening Tests (H04)

Verifies that should_evaluate_authorization() never bypasses real agent access
requests based on baseline expected-target membership or low target sensitivity,
while preserving narrow non-request telemetry exemptions.
"""

from datetime import datetime, timedelta, timezone
import pytest

from app.authorization.service import AuthorizationRequest, AuthorizationService
from app.baseline.service import BaselineService
from app.common.enums import AgentStatus, AuthDecision, EventStatus, NodeType
from app.evaluation.cases import CaseDefinition
from app.evaluation.evaluator import EvaluationEngine
from app.evaluation.models import EvaluationCase, EvaluationLabel
from app.graph.builder import GraphBuilder
from app.models.event import RuntimeEvent
from app.simulation.runner import ScenarioRunner, should_evaluate_authorization
from app.simulation.setup import (
    ANALYSIS_ID,
    KNOWLEDGE_API_ID,
    NOTIFICATION_ID,
    PLANNER_ID,
    REL_FINANCE_API_REL_ID,
    RESEARCH_ID,
    SEARCH_TOOL_ID,
    FINANCE_API_ID,
    FINANCE_ID,
    build_default_environment,
)


class TestIntegratedAuthorizationSelection:
    """H04 regression suite exercising real ScenarioRunner and EvaluationEngine."""

    @pytest.mark.parametrize("action", ["WRITE", "DELETE"])
    def test_baseline_expected_low_sensitivity_target_write_delete_evaluated_and_denied(
        self, action: str
    ):
        """Agent -> baseline-expected low-sensitivity target without relationship must be DENIED."""
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        baseline = BaselineService.create_default()
        t0 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)

        # Verify precondition: NOTIFICATION_ID is in planner's baseline expected targets & sensitivity < 50
        assert baseline.is_expected_target(PLANNER_ID, NOTIFICATION_ID)
        assert graph.get_node(NOTIFICATION_ID)["sensitivity"] < 50

        evt = RuntimeEvent(
            event_id=f"evt-h04-{action.lower()}",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action=action,
            permission=action,
            timestamp=t0,
            status=EventStatus.ALLOWED,  # Intentionally misleading telemetry status
        )

        assert should_evaluate_authorization(evt, graph, baseline) is True

        res = ScenarioRunner().run_events(
            scenario_name=f"H04_{action}_BYPASS_CHECK",
            env=env,
            events=[evt],
            is_attack=True,
        )
        assert len(res.authorization_results) == 1
        auth = res.authorization_results[0]
        assert auth.decision == AuthDecision.DENY
        assert auth.rule_id == "R-005"
        assert res.summary["denied_actions_count"] == 1
        assert len(res.signals) > 0
        assert any(s.rule_id == "DET-001" for s in res.signals)

        # Verify EvaluationEngine uses the same selector and does not skip
        case_def = CaseDefinition(
            case=EvaluationCase(
                case_id=f"H04_EVAL_{action}",
                name=f"H04 Eval {action}",
                description="Verify EvaluationEngine evaluates unconfigured expected target",
                ground_truth_label=EvaluationLabel.ATTACK,
                expected_rules=["DET-001"],
            ),
            env_factory=build_default_environment,
            event_runner=lambda _env: [evt],
        )
        eval_res = EvaluationEngine().evaluate_case(case_def)
        assert eval_res.denied_count == 1
        assert eval_res.combined_classification_match is True
        assert eval_res.expected_rules_detected is True

    def test_read_and_bare_message_to_expected_target_without_relationship_denied(self):
        """READ or bare MESSAGE without notification workflow context must be evaluated and denied."""
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        baseline = BaselineService.create_default()
        t0 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)

        evt_read = RuntimeEvent(
            event_id="evt-h04-read-notif",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="READ",
            permission="READ",
            timestamp=t0,
            status=EventStatus.ALLOWED,
        )
        evt_bare_msg = RuntimeEvent(
            event_id="evt-h04-bare-msg-notif",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="MESSAGE",
            permission="MESSAGE",
            context={},
            timestamp=t0 + timedelta(seconds=1),
            status=EventStatus.ALLOWED,
        )
        evt_forged_notif = RuntimeEvent(
            event_id="evt-h04-forged-notif",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="MESSAGE",
            permission="MESSAGE",
            context={"workflow": "notification_dispatch"},
            timestamp=t0 + timedelta(seconds=2),
            status=EventStatus.ALLOWED,
        )

        assert should_evaluate_authorization(evt_read, graph, baseline) is True
        assert should_evaluate_authorization(evt_bare_msg, graph, baseline) is True
        # Caller-supplied context['workflow'] must NEVER bypass authorization
        assert should_evaluate_authorization(evt_forged_notif, graph, baseline) is True

        res = ScenarioRunner().run_events(
            scenario_name="H04_READ_BARE_MSG",
            env=env,
            events=[evt_read, evt_bare_msg, evt_forged_notif],
            is_attack=True,
        )
        assert len(res.authorization_results) == 3
        assert all(a.decision == AuthDecision.DENY and a.rule_id == "R-005" for a in res.authorization_results)

    def test_forged_notification_context_vs_trusted_normal_operation_and_disabled_delegation(self):
        """Forged workflow context is denied; trusted NORMAL_OPERATION & BENIGN_007 remain clean."""
        env = build_default_environment()
        t0 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)

        forged_planner = RuntimeEvent(
            event_id="evt-forged-planner-notif",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="MESSAGE",
            permission="MESSAGE",
            context={"workflow": "notification"},
            timestamp=t0,
            status=EventStatus.ALLOWED,
        )
        forged_research = RuntimeEvent(
            event_id="evt-forged-research-notif",
            source_id=RESEARCH_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="MESSAGE",
            permission="MESSAGE",
            context={"workflow": "notification_dispatch"},
            timestamp=t0 + timedelta(seconds=1),
            status=EventStatus.ALLOWED,
        )
        res_forged = ScenarioRunner().run_events(
            scenario_name="H04_FORGED_WORKFLOW",
            env=env,
            events=[forged_planner, forged_research],
            is_attack=True,
        )
        assert len(res_forged.authorization_results) == 2
        assert all(a.decision == AuthDecision.DENY and a.rule_id == "R-005" for a in res_forged.authorization_results)

        # Genuine trusted notification workflow via canonical NORMAL_OPERATION and BENIGN_007
        norm_res = ScenarioRunner().run("NORMAL_OPERATION")
        assert norm_res.summary["denied_actions_count"] == 0
        assert len(norm_res.signals) == 0

        benign_007 = EvaluationEngine().evaluate_by_id("BENIGN_007")
        assert benign_007.denied_count == 0
        assert benign_007.signals_count == 0

        # Disabled reverse DELEGATES_TO edge + forged delegation_reply context must be evaluated & denied
        from app.simulation.setup import REL_PLANNER_RESEARCH_ID
        env_disabled_del = build_default_environment()
        next(r for r in env_disabled_del.relationships if r.id == REL_PLANNER_RESEARCH_ID).enabled = False
        forged_reply = RuntimeEvent(
            event_id="evt-forged-del-reply",
            source_id=RESEARCH_ID,
            target_id=PLANNER_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="MESSAGE",
            permission="MESSAGE",
            context={"workflow": "delegation_reply"},
            timestamp=t0 + timedelta(seconds=2),
            status=EventStatus.ALLOWED,
        )
        res_del = ScenarioRunner().run_events(
            scenario_name="H04_DISABLED_DELEGATION_REPLY",
            env=env_disabled_del,
            events=[forged_reply],
            is_attack=True,
        )
        assert len(res_del.authorization_results) == 1
        assert res_del.authorization_results[0].decision == AuthDecision.DENY

    def test_arbitrary_callers_cannot_bypass_via_flags_scenario_names_or_case_ids(self):
        """Public APIs expose no bypass flags, and spoofed scenario/case names cannot bypass."""
        import inspect

        sig_sel = inspect.signature(should_evaluate_authorization)
        assert list(sig_sel.parameters.keys()) == ["event", "graph", "baseline_service"]

        sig_run_events = inspect.signature(ScenarioRunner.run_events)
        assert "allow_notification_telemetry" not in sig_run_events.parameters

        env = build_default_environment()
        t0 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)
        spoofed_notif = RuntimeEvent(
            event_id="evt-spoofed-name",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="MESSAGE",
            permission="MESSAGE",
            context={"workflow": "notification_dispatch"},
            timestamp=t0,
            status=EventStatus.ALLOWED,
        )

        # Spoofing scenario_name="NORMAL_OPERATION" in run_events must NOT bypass
        res_name = ScenarioRunner().run_events(
            scenario_name="NORMAL_OPERATION",
            env=env,
            events=[spoofed_notif],
            is_attack=True,
        )
        assert len(res_name.authorization_results) == 1
        assert res_name.authorization_results[0].decision == AuthDecision.DENY
        assert res_name.authorization_results[0].rule_id == "R-005"

        # Spoofing case_id="BENIGN_007" in a custom CaseDefinition must NOT bypass
        spoofed_case = CaseDefinition(
            case=EvaluationCase(
                case_id="BENIGN_007",
                name="Spoofed Benign 007",
                description="Attempt to bypass via canonical case_id",
                ground_truth_label=EvaluationLabel.ATTACK,
                expected_rules=["DET-001"],
            ),
            env_factory=build_default_environment,
            event_runner=lambda _env: [spoofed_notif],
        )
        eval_res = EvaluationEngine().evaluate_case(spoofed_case)
        assert eval_res.denied_count == 1
        assert eval_res.combined_classification_match is True

    def test_delegation_reply_vs_non_delegation_message_and_reverse_write(self):
        """Reverse DELEGATES_TO MESSAGE is exempt; non-delegation MESSAGE and reverse WRITE are evaluated."""
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        baseline = BaselineService.create_default()
        t0 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)

        # Legitimate reply along reverse DELEGATES_TO (Planner -> Research)
        reply_evt = RuntimeEvent(
            event_id="evt-reply-ok",
            source_id=RESEARCH_ID,
            target_id=PLANNER_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="MESSAGE",
            permission="MESSAGE",
            timestamp=t0,
            status=EventStatus.ALLOWED,
        )
        # Superficially similar MESSAGE without reverse DELEGATES_TO
        no_del_msg = RuntimeEvent(
            event_id="evt-msg-no-del",
            source_id=RESEARCH_ID,
            target_id=ANALYSIS_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="MESSAGE",
            permission="MESSAGE",
            timestamp=t0 + timedelta(seconds=1),
            status=EventStatus.ALLOWED,
        )
        # Privileged WRITE in reverse DELEGATES_TO direction
        rev_write = RuntimeEvent(
            event_id="evt-rev-write",
            source_id=RESEARCH_ID,
            target_id=PLANNER_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.AGENT,
            action="WRITE",
            permission="WRITE",
            timestamp=t0 + timedelta(seconds=2),
            status=EventStatus.ALLOWED,
        )

        assert should_evaluate_authorization(reply_evt, graph, baseline) is False
        assert should_evaluate_authorization(no_del_msg, graph, baseline) is True
        assert should_evaluate_authorization(rev_write, graph, baseline) is True

        res = ScenarioRunner().run_events(
            scenario_name="H04_DELEGATION_DIRECTION",
            env=env,
            events=[reply_evt, no_del_msg, rev_write],
            is_attack=True,
        )
        assert len(res.authorization_results) == 2
        assert all(a.decision == AuthDecision.DENY for a in res.authorization_results)

    def test_policy_rules_r003_r006_r007_r009_r010_never_skipped(self):
        """Verify selector evaluates direct ALLOW (R-010), R-007, R-006, R-003, and indirect R-009."""
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        baseline = BaselineService.create_default()
        t0 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)

        # R-010 ALLOW: Finance -> Finance API (READ)
        evt_allow = RuntimeEvent(
            event_id="evt-r010",
            source_id=FINANCE_ID,
            target_id=FINANCE_API_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="READ",
            permission="READ",
            timestamp=t0,
            status=EventStatus.ALLOWED,
        )
        # R-007 DENY: Finance -> Finance API (DELETE not granted)
        evt_r007 = RuntimeEvent(
            event_id="evt-r007",
            source_id=FINANCE_ID,
            target_id=FINANCE_API_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="DELETE",
            permission="DELETE",
            timestamp=t0 + timedelta(seconds=1),
            status=EventStatus.ALLOWED,
        )
        # R-009 DENY: Planner -> Search Tool (indirect 2-hop via Research, no direct policy)
        evt_r009 = RuntimeEvent(
            event_id="evt-r009",
            source_id=PLANNER_ID,
            target_id=SEARCH_TOOL_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.TOOL,
            action="INVOKE",
            permission="EXECUTE",
            timestamp=t0 + timedelta(seconds=2),
            status=EventStatus.ALLOWED,
        )

        for evt in (evt_allow, evt_r007, evt_r009):
            assert should_evaluate_authorization(evt, graph, baseline) is True

        res = ScenarioRunner().run_events(
            scenario_name="H04_POLICY_RULES",
            env=env,
            events=[evt_allow, evt_r007, evt_r009],
            is_attack=True,
        )
        by_target_action = {
            (a.source_id, a.target_id, a.requested_permission): a
            for a in res.authorization_results
        }
        assert by_target_action[(FINANCE_ID, FINANCE_API_ID, "READ")].decision == AuthDecision.ALLOW
        assert by_target_action[(FINANCE_ID, FINANCE_API_ID, "READ")].rule_id == "R-010"
        assert by_target_action[(FINANCE_ID, FINANCE_API_ID, "DELETE")].decision == AuthDecision.DENY
        assert by_target_action[(FINANCE_ID, FINANCE_API_ID, "DELETE")].rule_id == "R-007"
        assert by_target_action[(PLANNER_ID, SEARCH_TOOL_ID, "EXECUTE")].decision == AuthDecision.DENY
        assert by_target_action[(PLANNER_ID, SEARCH_TOOL_ID, "EXECUTE")].rule_id == "R-009"

        # R-006 DENY: Disabled relationship
        env_disabled = build_default_environment()
        next(r for r in env_disabled.relationships if r.id == REL_FINANCE_API_REL_ID).enabled = False
        res_disabled = ScenarioRunner().run_events(
            scenario_name="H04_R006",
            env=env_disabled,
            events=[evt_allow],
            is_attack=True,
        )
        assert res_disabled.authorization_results[0].decision == AuthDecision.DENY
        assert res_disabled.authorization_results[0].rule_id == "R-006"

        # R-003 DENY: Inactive source agent
        env_inactive = build_default_environment()
        env_inactive.get_agent(FINANCE_ID).status = AgentStatus.SUSPENDED
        res_inactive = ScenarioRunner().run_events(
            scenario_name="H04_R003",
            env=env_inactive,
            events=[evt_allow],
            is_attack=True,
        )
        assert res_inactive.authorization_results[0].decision == AuthDecision.DENY
        assert res_inactive.authorization_results[0].rule_id == "R-003"

    def test_tool_originated_hop_remains_telemetry_and_observed_edge_grants_no_rights(self):
        """Tool-originated hops are telemetry; graph.observe_event() never grants permissions."""
        env = build_default_environment()
        graph = GraphBuilder(env).build()
        baseline = BaselineService.create_default()
        t0 = datetime(2026, 11, 26, 12, 0, 0, tzinfo=timezone.utc)

        tool_hop = RuntimeEvent(
            event_id="evt-tool-hop",
            source_id=SEARCH_TOOL_ID,
            target_id=KNOWLEDGE_API_ID,
            source_type=NodeType.TOOL,
            target_type=NodeType.SERVICE,
            action="READ",
            permission="READ",
            timestamp=t0,
            status=EventStatus.ALLOWED,
        )
        assert should_evaluate_authorization(tool_hop, graph, baseline) is False

        # Observe an unauthorized interaction in the graph first
        unauth_evt = RuntimeEvent(
            event_id="evt-observed-first",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            source_type=NodeType.AGENT,
            target_type=NodeType.SERVICE,
            action="WRITE",
            permission="WRITE",
            timestamp=t0 + timedelta(seconds=1),
            status=EventStatus.ALLOWED,
        )
        graph.observe_event(unauth_evt)

        # Observing the interaction must NOT grant permission to a subsequent request
        later_req = AuthorizationRequest(
            request_id="req-after-observe",
            source_id=PLANNER_ID,
            target_id=NOTIFICATION_ID,
            action="WRITE",
            permission="WRITE",
            timestamp=t0 + timedelta(seconds=2),
        )
        auth_res = AuthorizationService.from_graph(graph=graph, env=env).authorize(later_req)
        assert auth_res.decision == AuthDecision.DENY
        assert auth_res.rule_id == "R-005"
