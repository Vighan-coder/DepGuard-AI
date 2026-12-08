
from packaging.requirements import Requirement, InvalidRequirement


def parse_requirements(content: str):
    dependencies = []
    errors = []

    lines = content.splitlines()

    for line_number, line in enumerate(lines, start=1):
        line = line.strip()

        # Ignore empty lines and comments
        if not line or line.startswith("#"):
            continue

        # Skip pip options and included requirement files for now
        if line.startswith(("-", "--")):
            continue

        try:
            requirement = Requirement(line)

            dependency = {
                "name": requirement.name,
                "version_specifier": str(requirement.specifier),
                "extras": list(requirement.extras),
                "marker": str(requirement.marker) if requirement.marker else None
            }

            dependencies.append(dependency)

        except InvalidRequirement:
            errors.append({
                "line": line_number,
                "content": line,
                "error": "Invalid requirement format"
            })

    return {
        "total_dependencies": len(dependencies),
        "dependencies": dependencies,
        "errors": errors
    }
