from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT=Path(__file__).parents[1]/'scripts'/'intelligence_corpus'/'normalize_os_lifecycle.py'
SPEC=importlib.util.spec_from_file_location('centaurus_os_lifecycle',SCRIPT)
assert SPEC and SPEC.loader
N=importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(N)

def test_not_offered_transitions_to_end_of_support():
    r={'standard_support':{'end_date':'2025-01-31','reported_end_dates':[]},'extended_support':{'status':'not_offered'}}
    assert N.lifecycle_status_at(r,'2026-11-18')=='end_of_support'

def test_extended_support_requires_explicit_start_boundary():
    r={'standard_support':{'end_date':'2025-01-31'},'extended_support':{'status':'scheduled','start_date':'2025-02-01','end_date':'2027-01-31'}}
    assert N.lifecycle_status_at(r,'2026-11-18')=='extended_support'
    r['extended_support']['start_date']='UNKNOWN'
    assert N.lifecycle_status_at(r,'2026-11-18')=='needs_review'

def test_cpe_mapping_is_exact_and_unambiguous():
    b=N.CPE_BINDINGS[3]
    rec={'id':b['record_id']}
    assert N.find_lifecycle_record([rec],b) is rec
    with pytest.raises(ValueError,match='found 2'):
        N.find_lifecycle_record([rec,dict(rec)],b)
    no_record=next(x for x in N.CPE_BINDINGS if x['record_id'] is None)
    with pytest.raises(ValueError,match='No primary-source lifecycle record'):
        N.find_lifecycle_record([rec],no_record)

def test_nvd_family_counts_and_exact_cpe_counts_keep_distinct_scopes():
    cache={k:10 for k in N.FAMILY_CACHE_KEYS}
    cache.update({b['key']:2 for b in N.CPE_BINDINGS})
    records=[{'id':b['record_id']} for b in N.CPE_BINDINGS]
    claims={x:{'retrieval_date':'2026-11-18','state':'MEASURED'} for x in {'CL-NVD-ICS-RTOS-EOL-CVE-INTERSECTION','CL-QNX-CPE-EXACT-COUNTS','CL-VXWORKS-6X-LIFECYCLE-NOT-TRACTABLE'}}
    result=N.build_nvd_metrics(cache,records,claims,claims,'SRC-NVD','DS-NVD','SS-NVD')
    assert len(result)==18
    assert sum(x['scope']=='family_keyword_search' for x in result)==4
    assert sum(x['scope']=='exact_version_cpe' for x in result)==14
    assert all(x['asset_applicability']=='UNKNOWN' for x in result)
    vx6=[x for x in result if x['family']=='VxWorks' and x['scope']=='exact_version_cpe' and x['query_key'].find(':6.')>=0]
    assert len(vx6)==5
    assert all(x['lifecycle_record_id'] is None and x['lifecycle_match_state']=='no_primary_lifecycle_record' for x in vx6)
    assert all('No primary-source lifecycle row' in x['lifecycle_context'] or 'No primary-source lifecycle record' in x['lifecycle_context'] or 'Lifecycle status UNKNOWN' in x['lifecycle_context'] for x in vx6)

def test_unmapped_cache_key_fails_closed():
    cache={k:1 for k in N.FAMILY_CACHE_KEYS}
    cache.update({b['key']:1 for b in N.CPE_BINDINGS})
    cache['cpe:unmapped']=1
    with pytest.raises(ValueError,match='extra'):
        N.build_nvd_metrics(cache,[],{}, {},'SRC-NVD','DS-NVD','SS-NVD')

def test_lifecycle_schema_preserves_unknowns_and_review_gate():
    schema=N.schema_validator(N.ROOT,'os-lifecycle-record.schema.json')
    record={'id':'EXAMPLE-RTOS-1-0','product':{'vendor':'Example','name':'Example RTOS 1.0','version':'1.0','edition':'Standard','channel':'stable','build':'UNKNOWN','architecture':'UNKNOWN'},'lifecycle_policy':'fixed_lifecycle','lifecycle_status_at_review':'end_of_support','reviewed_at':'2026-11-18','standard_support':{'start_date':'UNKNOWN','end_date':'2025-01-31'},'extended_support':{'status':'not_offered','start_date':'UNKNOWN','end_date':'UNKNOWN'},'source_evidence':[{'publisher':'Example','url':'https://example.test/lifecycle','role':'vendor_lifecycle','retrieved_at':'2026-11-18'}],'independent_assessments':dict.fromkeys(['installed_host_fact','vulnerability_applicability','exploitation_status','repository_tested_platform_support','package_set'],'UNKNOWN'),'caveats':['No installed host identity is established.']}
    normalized={'lifecycle_record_id':'LR-EXAMPLE-RTOS-1-0','native_record_id':'EXAMPLE-RTOS-1-0','source_id':'SRC-EXAMPLE','dataset_id':'DS-EXAMPLE','snapshot_id':'SS-RECORDS','coverage_snapshot_id':'SS-COVERAGE','product':record['product'],'lifecycle_policy':record['lifecycle_policy'],'lifecycle_status_at_review':record['lifecycle_status_at_review'],'status_semantic_type':'DERIVED','reviewed_at':record['reviewed_at'],'standard_support':record['standard_support'],'extended_support':record['extended_support'],'source_evidence':record['source_evidence'],'independent_assessments':record['independent_assessments'],'caveats':record['caveats'],'coverage_id':'COV-EXAMPLE','coverage_item_status':'documented','dataset_evidence_claim_ids':['CL-EXAMPLE'],'dataset_claim_scope':'dataset_level_only; not asserted independently by each release row','review_state':'REVIEW_REQUIRED','provenance':{'source_branch':'andromeda-evolution','source_commit':'a'*40,'source_tree':'b'*40,'source_path':'knowledge/os_lifecycle/example.v1.yaml','source_blob_sha':'c'*40,'coverage_source_path':'knowledge/os_lifecycle/example_coverage.v1.yaml','coverage_source_blob_sha':'d'*40,'normalizer_version':'1.0.0'},'limitations':{'coverage_statement':'One record; partial coverage.','coverage_exhaustive_claim':False,'not_yet_represented':['other releases'],'installed_host_fact':'UNKNOWN','vulnerability_applicability':'UNKNOWN','exploitation_status':'UNKNOWN'}}
    schema.validate(normalized)
    assert normalized['review_state']=='REVIEW_REQUIRED'
    assert normalized['independent_assessments']['vulnerability_applicability']=='UNKNOWN'
    assert normalized['limitations']['coverage_exhaustive_claim'] is False
