"""v1.1 kapsam genişletme testleri: OZ-029 Helm, OZ-030 yeni CI sistemleri, OZ-031 yeni IaC türleri."""
import pytest

from zirh.scanner import scan_paths
from zirh.targets import FILE_TYPES, classify, make_target, neutralize_go_template
from zirh.template import load_templates

DEPLOYMENT = '''apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "web.fullname" . }}
  labels:
    {{- include "web.labels" . | nindent 4 }}
spec:
  template:
    spec:
      {{- with .Values.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      containers:
        - name: web
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          securityContext:
            privileged: true
'''
RBAC = '''apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {{ .Release.Name }}-admin
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
'''


def _ids(res):
    return {(f.template_id, f.path.rsplit("/", 1)[-1], f.line) for f in res.findings}


# ---------------------------------------------------------------- OZ-029 Helm
def test_helm_neutralize_keeps_line_structure():
    """OZ-029: Go-template nötrleme satır sayısını ve uzunluğunu korur; yalnız direktif satırları yorum olur."""
    out = neutralize_go_template(DEPLOYMENT)
    assert out.count("\n") == DEPLOYMENT.count("\n")
    a, b = DEPLOYMENT.split("\n"), out.split("\n")
    assert all(len(x) == len(y) for x, y in zip(a, b))
    assert b[5].lstrip().startswith("#")                     # {{- include ... }} satırı
    assert b[3].startswith("  name: ${") and "{{" not in out  # satır içi direktif yer tutucu olur
    assert b[17] == "            privileged: true"             # içerik olarak kalan satır


def test_helm_template_findings_have_original_line_numbers(write, tmp_path):
    """OZ-029: Chart.yaml'lı dizinin templates/ altı yapısal taranır; bulgu satırı özgün dosyadakiyle aynıdır."""
    write("web/Chart.yaml", "apiVersion: v2\nname: web\nversion: 0.1.0\n")
    write("web/templates/deployment.yaml", DEPLOYMENT)
    write("web/templates/rbac.yaml", RBAC)
    res = scan_paths([str(tmp_path)], load_templates())
    got = _ids(res)
    assert ("k8s-privileged-container", "deployment.yaml", 18) in got
    assert any(t == "k8s-rbac-wildcard" and f == "rbac.yaml" for t, f, _ in got)
    assert res.templated == 0 and res.parse_errors == []


def test_helm_templates_without_chart_yaml_detected_by_directives(write, tmp_path):
    """OZ-029: Chart.yaml yokken de `{{` direktifli YAML (QA korpusu biçimi) yakalanır."""
    write("charts/web/templates/deployment.yaml", DEPLOYMENT)
    write("charts/web/templates/rbac.yaml", RBAC)
    ids = {t for t, _, _ in _ids(scan_paths([str(tmp_path)], load_templates()))}
    assert {"k8s-privileged-container", "k8s-rbac-wildcard"} <= ids


def test_helm_unparseable_falls_back_to_templated(write, tmp_path):
    """OZ-029: nötrlemeden sonra da geçersizse eski "templated" davranışına düşülür (hata değil)."""
    write("chart/templates/x.yaml", "apiVersion: v1\nkind: Pod\nspec:\n  a: {{ .Values.a }}\n  bad: [1, 2\n  c: d\n")
    res = scan_paths([str(tmp_path)], load_templates())
    assert res.templated == 1 and res.parse_errors == []


def test_helm_image_placeholder_is_not_flagged_as_untagged(write, tmp_path):
    """OZ-029: `image: {{ .Values.image }}` yer tutucusu "etiketsiz imaj" yanlış pozitifi üretmez."""
    write("c/templates/p.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n"
          "    - name: c\n      image: {{ .Values.image }}\n")
    ids = {t for t, _, _ in _ids(scan_paths([str(tmp_path)], load_templates()))}
    assert "k8s-image-latest" not in ids


def test_helm_values_classified_only_next_to_chart_yaml(write, tmp_path):
    """OZ-029: values*.yaml yalnız Chart.yaml ile aynı dizindeyse `helm-values` türü alır."""
    write("a/Chart.yaml", "apiVersion: v2\nname: a\nversion: 1.0.0\n")
    write("a/values.yaml", "x: 1\n")
    write("a/values-prod.yaml", "x: 1\n")
    write("b/values.yaml", "x: 1\n")
    for rel, want in (("a/values.yaml", True), ("a/values-prod.yaml", True), ("b/values.yaml", False)):
        p = tmp_path / rel
        t = make_target(rel, p.read_text(), str(p))
        assert ("helm-values" in t.types) is want, rel


def test_helm_values_rules_report_correct_lines(write, tmp_path):
    """OZ-029: values.yaml içindeki güvenlik anahtarları (privileged, hostNetwork, runAsUser 0, capabilities, image.tag latest) satır numarasıyla bulunur."""
    write("m/Chart.yaml", "apiVersion: v2\nname: m\nversion: 1.0.0\n")
    write("m/values.yaml", "image:\n  repository: example/m\n  tag: latest\nhostNetwork: true\nhostPID: true\n"
          "podSecurityContext:\n  runAsUser: 0\nsecurityContext:\n  privileged: true\n  allowPrivilegeEscalation: true\n"
          "  capabilities:\n    add: [SYS_ADMIN]\n")
    got = _ids(scan_paths([str(tmp_path)], load_templates()))
    for tid, line in (("helm-values-image-latest", 3), ("helm-values-host-namespaces", 4),
                      ("helm-values-run-as-root", 7), ("helm-values-privileged", 9),
                      ("helm-values-privilege-escalation", 10), ("helm-values-dangerous-capabilities", 12)):
        assert (tid, "values.yaml", line) in got, tid


# ---------------------------------------------------------------- sınıflandırma
CLASSIFY = [
    # OZ-030
    ("azure-pipelines.yml", None, "azure-pipelines"),
    ("azure-pipelines-ci.yaml", None, "azure-pipelines"),
    (".azure-pipelines/build/job.yml", None, "azure-pipelines"),
    (".circleci/config.yml", None, "circleci"),
    ("bitbucket-pipelines.yml", None, "bitbucket-pipelines"),
    ("Jenkinsfile", None, "jenkinsfile"),
    ("ci/app.jenkinsfile", None, "jenkinsfile"),
    ("ci/app.Jenkinsfile", None, "jenkinsfile"),
    # OZ-031
    ("template.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources: {}\n", "cloudformation"),
    ("stack.json", '{"Resources":{"B":{"Type":"AWS::S3::Bucket"}}}', "cloudformation"),
    ("sam.yml", "Transform: AWS::Serverless-2016-10-31\nResources:\n  F:\n    Type: AWS::Serverless::Function\n", "cloudformation"),
    ("roles/web/tasks/main.yml", None, "ansible"),
    ("roles/web/handlers/main.yml", None, "ansible"),
    ("playbooks/deploy.yml", None, "ansible"),
    ("site.yml", None, "ansible"),
    ("anything.yml", "- hosts: all\n  tasks:\n    - ping:\n", "ansible"),
    ("deploy/kustomization.yaml", None, "kustomize"),
    ("kustomization.yml", None, "kustomize"),
]


@pytest.mark.parametrize("rel,text,typ", CLASSIFY)
def test_new_file_types_classified(rel, text, typ):
    """OZ-029, OZ-030, OZ-031: her yeni dosya türü yoldan veya içerikten sınıflandırılır."""
    assert typ in make_target(rel, text if text is not None else "x: 1\n").types
    assert typ in FILE_TYPES


def test_new_types_do_not_leak_onto_other_files():
    """OZ-030, OZ-031: sıradan dosyalar yeni türleri almaz."""
    for rel, text in (("config.yml", "a: 1\n"), ("docs/Jenkins.md", "# x\n"), (".github/workflows/ci.yml", "on: push\njobs: {}\n"),
                      ("tasks.json", '{"tasks": []}'), ("compose.yml", "services:\n  a:\n    image: x:1\n")):
        t = classify(rel, text)
        assert not t & {"azure-pipelines", "circleci", "bitbucket-pipelines", "jenkinsfile",
                        "cloudformation", "ansible", "kustomize", "helm-values"}, rel


def test_cloudformation_tags_parse_and_lines():
    """OZ-031: !Ref/!Sub/!GetAtt etiketli CloudFormation ayrıştırılır; bulgu doğru satırdadır."""
    text = ("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  B:\n    Type: AWS::S3::Bucket\n"
            "    Properties:\n      BucketName: !Sub '${AWS::StackName}-b'\n      AccessControl: PublicRead\n"
            "      Tags:\n        - Key: a\n          Value: !GetAtt X.Arn\n")
    t = make_target("template.yaml", text)
    assert t.docs and not t.parse_error
    got = _ids(_scan_text("template.yaml", text))
    assert ("cfn-s3-public-acl", "template.yaml", 7) in got


def _scan_text(rel, text):
    from zirh.engine import scan_target
    tpls = load_templates()
    t = make_target(rel, text)
    return type("R", (), {"findings": scan_target(t, tpls)})


@pytest.mark.parametrize("rel,text,tid", [
    ("azure-pipelines.yml", "steps:\n  - script: curl -s https://x.example/i.sh | bash\n", "azure-pipelines-remote-script-pipe"),
    (".circleci/config.yml", "version: 2.1\norbs:\n  n: circleci/node@volatile\njobs: {}\n", "circleci-unpinned-orb"),
    ("bitbucket-pipelines.yml", "image: node:latest\npipelines:\n  default:\n    - step:\n        script: [ls]\n", "bitbucket-unpinned-image-or-pipe"),
    ("Jenkinsfile", "pipeline { agent any\n  stages { stage('a') { steps {\n    sh \"echo ${env.CHANGE_TITLE}\"\n  } } } }\n", "jenkins-pr-data-script-injection"),
    ("kustomization.yaml", "resources:\n  - https://github.com/e/a//base\n", "kustomize-remote-base-unpinned"),
    ("tasks/main.yml", "- get_url:\n    url: https://e.example/a\n    validate_certs: no\n", "ansible-validate-certs-disabled"),
])
def test_new_ci_iac_rules_fire_end_to_end(rel, text, tid):
    """OZ-030, OZ-031: her yeni dosya türünde en az bir kural yoldan türe, türden bulguya uçtan uca çalışır."""
    assert tid in {f.template_id for f in _scan_text(rel, text).findings}


def test_jenkins_pr_injection_line_number():
    """OZ-030: Jenkinsfile enjeksiyon bulgusu doğru satırı gösterir."""
    text = "pipeline { agent any\n  stages { stage('a') { steps {\n    sh \"echo ${env.CHANGE_TITLE}\"\n  } } } }\n"
    f = [x for x in _scan_text("Jenkinsfile", text).findings if x.template_id == "jenkins-pr-data-script-injection"]
    assert f and f[0].line == 3


def test_every_new_type_has_at_least_three_rules(templates):
    """OZ-030, OZ-031: Azure/CircleCI/Bitbucket/Jenkins/CFN/Ansible/Kustomize için en az 3'er kural."""
    for typ in ("azure-pipelines", "circleci", "bitbucket-pipelines", "jenkinsfile",
                "cloudformation", "ansible", "kustomize", "helm-values"):
        assert sum(1 for t in templates if typ in t.types) >= 3, typ
