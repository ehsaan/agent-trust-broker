"""Fill secrets into a web form that is open in the worker's browser."""
from ..worker import Worker


def params(page: dict, fields: dict[str, str]) -> dict:
    """What the owner sees: the page, where each item goes, and what else is in the form."""
    return {"page": page["page"], "fields": [{"field": f["label"], "item": fields[f["ref"]]} for f in page["fields"]],
            "others": page["others"]}


async def run(worker: Worker, context: dict, values: dict[str, str]) -> dict:
    filled = await worker.call("fill", id=context["session"], print=context["print"],
                               values={ref: [item, values[item]] for ref, item in context["fields"].items()})
    return {**filled, "note": "Filled in. Take a snapshot, then submit with browser_click. "
                              "Nothing on this page can be changed any more, also not in later steps of it."}
