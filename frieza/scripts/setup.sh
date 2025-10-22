#!/bin/bash

# Create necessary directories
mkdir -p core modules config scripts output

# Install required Python packages
pip install -r requirements.txt

echo "Setup complete!"