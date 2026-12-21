{%- for categories in sections.values() -%}
    {%- for category, entries in categories.items() if entries -%}
        {{- "\n### " ~ definitions[category].name ~ "\n\n" -}}
        {%- for entry, pull_requests in entries.items() -%}
            {{- "- " ~ entry -}}
            {%- if pull_requests -%}
                {{- " (" ~ (pull_requests | join(", ")) ~ ")" -}}
            {%- endif -%}
            {{- "\n" -}}
        {%- endfor -%}
    {%- endfor -%}
{%- endfor -%}
