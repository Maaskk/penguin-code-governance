"""Two authored reports, frozen reference, blinded rubric and chart revision."""
import argparse
import hashlib
import json
from pathlib import Path
from time import perf_counter
from typing import Literal
from xml.etree import ElementTree as ET

from app.course_analytics.evaluation import Reference, Report, Score, Strict, blind, score


def read(path, cls):
    with path.open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384:
        raise ValueError("fixture_size")
    return cls.model_validate_json(raw)


class VisualCritique(Strict):
    provenance: Literal["scripted_fixture"]
    change: Literal["show_denominators"]


def chart(results, critique=None):
    root = ET.Element("svg",xmlns="http://www.w3.org/2000/svg",viewBox="0 0 640 210",
                      role="img")
    def label(parent,x,y,value):
        ET.SubElement(parent,"text",x=str(x),y=str(y),fill="#172736",
                      attrib={"font-family":"sans-serif","font-size":"16"}).text=value
    label(root,16,30,"Critères objectifs satisfaits par rapport")
    label(root,16,57,"Unité : critères vérifiés sur cinq par rapport")
    for i,(name,scorecard) in enumerate(results.items()):
        objectives=[c for c in scorecard.checks if c.provenance=="authored_reference"]
        total=len(objectives)
        count=sum(c.passed is True for c in objectives)
        group=ET.SubElement(root,"g",id=name)
        y=78+i*54
        label(group,16,y+18,name)
        ET.SubElement(group,"rect",x="80",y=str(y),width=str(64*count),height="22",fill="#246264")
        label(group,420,y+18,f"{count} / {total}" if critique else str(count))
    return ET.tostring(root, encoding="utf-8",xml_declaration=True)


def verify_chart(svg, results, revised):
    ns={"s":"http://www.w3.org/2000/svg"}
    groups=ET.fromstring(svg).findall("s:g",ns)
    if [g.get("id") for g in groups]!=list(results):
        raise ValueError("chart_series_mismatch")
    for group,card in zip(groups,results.values()):
        checks=card.checks[:5]
        count=sum(c.passed is True for c in checks)
        expected=f"{count} / {len(checks)}" if revised else str(count)
        if (group.find("s:rect",ns).get("width")!=str(count*64)
            or group.findall("s:text",ns)[-1].text!=expected):
            raise ValueError("chart_total_mismatch")


def generate(fixtures, out):
    out.mkdir(parents=True,exist_ok=False)
    reference=read(fixtures/"reference.json",Reference)
    reports={k:read(fixtures/(n+".json"),Report) for k,n in
             (("baseline","V1"),("external_feedback","V2"))}
    start=perf_counter()
    ballot,key=blind(reports,24)
    cards={label:score(report,reference) for label,report in ballot.items()}
    elapsed=perf_counter()-start
    by_version={n:cards[next(k for k,v in key.items() if v==variant)]
                for n,variant in (("V1","baseline"),("V2","external_feedback"))}
    critique=VisualCritique(provenance="scripted_fixture",change="show_denominators")
    image_hashes={}
    for stage,comment in (("V1",None),("V2",critique)):
        svg=chart(by_version,comment)
        verify_chart(svg,by_version,comment is not None)
        (out/(stage+".svg")).write_bytes(svg)
        image_hashes[stage]=hashlib.sha256(svg).hexdigest()
    result={"schema":"course.paired-evaluation.v1","seed":24,"decoding_after_scoring":key,
            "provenance":"authored public examples and reference, one case",
            "blinded_scores":{k:v.model_dump() for k,v in cards.items()},
            "variant_execution":"authored simulations; no generation measured",
            "visual_critique":critique.model_dump(),"image_sha256":image_hashes,
            "independent_chart_check":True,"vision_model_status":"not_tested",
            "judge_model_status":"not_tested","model_calls":0,"tokens":None,
            "scoring_seconds":elapsed,"population_confidence_interval":None}
    def save(name,value):
        (out/name).write_text(json.dumps(value,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    save("evaluation.json",result)
    save("score.schema.json",Score.model_json_schema())
    save("report.schema.json",Report.model_json_schema())
    save("blinded-ballot.json",{k:v.model_dump() for k,v in ballot.items()})
    return result


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("output",type=Path)
    args=p.parse_args()
    generate(Path(__file__).resolve().parents[1]/"docs/course/reflection-fixtures",args.output)
