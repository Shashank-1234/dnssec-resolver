"""Reproducible live benchmark entry point; retains every failed attempt."""
import runpy

if __name__ == '__main__':
    runpy.run_module('experiments.live', run_name='__main__')
