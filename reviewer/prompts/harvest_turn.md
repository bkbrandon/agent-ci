Audit the current criteria YAML files against the repository manifests and recent human review comments.
Existing criteria count: {{existing_count}}

Existing files:
```json
{{existing_files_json}}
```

Manifests:
```json
{{manifests_json}}
```

Recent @{{human_login}} PR review comments:
```json
{{human_comments_json}}
```

Return a HarvestProposal containing only filenames under the criteria directory whose criteria need additions or refinements (leave updated_files empty if current criteria are already complete and accurate).
