"""Parsers for OpenAPI, Swagger, Postman v2.1, GraphQL, and JSON request collections."""

import json
from dataclasses import dataclass, field
from typing import Any

import yaml


@dataclass(frozen=True, slots=True)
class ApiEndpointSpec:
    method: str
    path: str
    parameters: list[str] = field(default_factory=list)
    deprecated: bool = False
    requires_auth: bool = True
    summary: str = ""


def parse_api_specification(raw_content: str, spec_format: str) -> list[ApiEndpointSpec]:
    """Parse an API definition string into normalized ApiEndpointSpec records."""
    data = yaml.safe_load(raw_content) if spec_format in {"openapi", "swagger"} else json.loads(raw_content)
    endpoints: list[ApiEndpointSpec] = []

    if spec_format in {"openapi", "swagger"} and isinstance(data, dict):
        for path, path_item in (data.get("paths") or {}).items():
            if not isinstance(path_item, dict):
                continue
            for method, op in path_item.items():
                if method.lower() not in {"get", "post", "put", "patch", "delete", "options", "head"}:
                    continue
                op_dict = op if isinstance(op, dict) else {}
                params = [p.get("name", "") for p in op_dict.get("parameters", []) if isinstance(p, dict) and p.get("name")]
                endpoints.append(
                    ApiEndpointSpec(
                        method=method.upper(),
                        path=path,
                        parameters=params,
                        deprecated=bool(op_dict.get("deprecated", False)),
                        requires_auth="security" not in op_dict or bool(op_dict.get("security")),
                        summary=str(op_dict.get("summary") or ""),
                    )
                )
        return endpoints

    if spec_format == "postman" and isinstance(data, dict):
        def _walk_items(items: list[dict[str, Any]]) -> None:
            for item in items:
                if "item" in item:
                    _walk_items(item["item"])
                req = item.get("request")
                if isinstance(req, dict):
                    url_obj = req.get("url", {})
                    raw_url = url_obj.get("raw", "") if isinstance(url_obj, dict) else str(url_obj)
                    endpoints.append(
                        ApiEndpointSpec(
                            method=str(req.get("method", "GET")).upper(),
                            path=raw_url,
                            summary=str(item.get("name") or ""),
                        )
                    )

        _walk_items(data.get("item", []))
        return endpoints

    if spec_format == "graphql" and isinstance(data, dict):
        schema = data.get("data", {}).get("__schema", data.get("__schema", {}))
        for t in schema.get("types", []):
            if t.get("name") in {"Query", "Mutation"}:
                for f in t.get("fields", []) or []:
                    endpoints.append(
                        ApiEndpointSpec(
                            method="POST",
                            path=f"/graphql#{t['name']}.{f['name']}",
                            parameters=[a["name"] for a in f.get("args", []) if "name" in a],
                            deprecated=bool(f.get("isDeprecated", False)),
                        )
                    )
        return endpoints

    if spec_format == "json_collection" and isinstance(data, list):
        for entry in data:
            if isinstance(entry, dict) and entry.get("path"):
                endpoints.append(
                    ApiEndpointSpec(
                        method=str(entry.get("method", "GET")).upper(),
                        path=str(entry["path"]),
                        parameters=list(entry.get("parameters", [])),
                    )
                )
    return endpoints
