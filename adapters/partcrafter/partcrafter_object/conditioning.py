"""C-02 conditioning paths from the pinned PartCrafter object CLI."""

from io import BytesIO


def condition_image(data, mode, context):
    from PIL import Image

    with Image.open(BytesIO(data), formats=["PNG"]) as image:
        if image.mode not in ("RGB", "RGBA"):
            raise ValueError("expected RGB or RGBA PNG")
        if mode == "none":
            return image.copy()

    import cv2
    import numpy as np
    import torch
    from torch.nn.functional import pad

    context.record_fallback("partcrafter.alpha_png", "decode, area resize and find the alpha bounds")
    rgba = cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_UNCHANGED)
    if rgba is None or rgba.ndim != 3 or rgba.shape[2] != 4:
        raise ValueError("alpha_crop requires an alpha channel")
    height, width = rgba.shape[:2]
    limit = max(height, width)
    if limit > 2000:
        scale = 2000 / limit
        rgba = cv2.resize(rgba, (int(width * scale), int(height * scale)),
                          interpolation=cv2.INTER_AREA)
    if rgba.dtype != np.uint8:
        rgba = (rgba * (255.0 / np.iinfo(rgba.dtype).max)).astype(np.uint8)

    alpha = rgba[:, :, 3].copy()
    histogram = cv2.calcHist([alpha], [0], None, [20], [0, 256])
    minimum = alpha.size * 0.01
    if histogram[0, 0] < minimum or histogram[-1, 0] < minimum:
        raise ValueError("alpha_crop requires sufficient transparent and opaque pixels")

    rows, columns = np.nonzero(alpha)
    x, y = int(columns.min()), int(rows.min())
    width, height = int(columns.max()) - x + 1, int(rows.max()) - y + 1
    device = context.logical_device
    rgb = cv2.cvtColor(rgba[y:y + height, x:x + width], cv2.COLOR_BGRA2RGB)
    foreground = torch.from_numpy(rgb).to(device).float().permute(2, 0, 1) / 255.0
    opacity = torch.from_numpy(alpha[y:y + height, x:x + width]).to(device).float() / 255.0
    composite = foreground * opacity + (1.0 - opacity)
    border = int(max(width, height) * 0.1)
    horizontal = border + max(0, height - width) // 2
    vertical = border + max(0, width - height) // 2
    padded = pad(composite, (horizontal, horizontal, vertical, vertical), value=1.0)
    return Image.fromarray((padded.permute(1, 2, 0).cpu().numpy() * 255.0).astype(np.uint8))
